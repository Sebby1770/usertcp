#include "reasm.h"

#include <string.h>

#include "net.h" /* seq_lt / seq_le / seq_gt / seq_ge */

void reasm_reset(struct reasm *r) {
    for (int i = 0; i < TCP_REASM_SEGS; i++)
        r->segs[i].used = 0;
}

int reasm_count(const struct reasm *r) {
    int n = 0;
    for (int i = 0; i < TCP_REASM_SEGS; i++)
        if (r->segs[i].used)
            n++;
    return n;
}

/* End of a stored segment, in sequence space. */
static uint32_t seg_end(const struct reasm_seg *s) {
    return s->seq + s->len;
}

int reasm_insert(struct reasm *r, uint32_t rcv_nxt, uint32_t seq,
                 const uint8_t *data, size_t len) {
    if (len == 0)
        return 0;

    /* Trim the part that has already been delivered. Doing this first means
     * every byte in the queue is genuinely still missing, which keeps the
     * SACK blocks honest and stops a retransmission from re-queueing old
     * data behind the current window. */
    if (seq_lt(seq, rcv_nxt)) {
        uint32_t skip = rcv_nxt - seq;
        if (skip >= len)
            return 0; /* entirely old */
        data += skip;
        len -= skip;
        seq = rcv_nxt;
    }

    /* Segments longer than a slot are truncated rather than refused: the
     * bytes we keep are still useful, and the tail will be retransmitted
     * because we will not acknowledge it. */
    if (len > TCP_REASM_SEG_LEN)
        len = TCP_REASM_SEG_LEN;

    uint32_t end = seq + (uint32_t)len;

    /* Skip anything already covered by a queued segment. Exact and partial
     * duplicates are common after a spurious retransmission. */
    for (int i = 0; i < TCP_REASM_SEGS; i++) {
        const struct reasm_seg *s = &r->segs[i];
        if (!s->used)
            continue;
        if (seq_le(s->seq, seq) && seq_ge(seg_end(s), end))
            return 0; /* fully contained in an existing slot */
    }

    for (int i = 0; i < TCP_REASM_SEGS; i++) {
        struct reasm_seg *s = &r->segs[i];
        if (s->used)
            continue;
        s->used = 1;
        s->seq = seq;
        s->len = (uint16_t)len;
        memcpy(s->data, data, len);
        return 1;
    }

    return -1; /* queue full */
}

size_t reasm_pop(struct reasm *r, uint32_t *rcv_nxt, uint8_t *out, size_t cap) {
    size_t written = 0;

    for (;;) {
        /* Find a segment that covers the current rcv_nxt. Overlapping
         * segments are handled here rather than at insert time: whichever
         * slot happens to contain rcv_nxt contributes its tail, and the
         * others are discarded once they fall below the advancing edge. */
        struct reasm_seg *hit = NULL;
        for (int i = 0; i < TCP_REASM_SEGS; i++) {
            struct reasm_seg *s = &r->segs[i];
            if (!s->used)
                continue;
            if (seq_le(s->seq, *rcv_nxt) && seq_gt(seg_end(s), *rcv_nxt)) {
                hit = s;
                break;
            }
        }
        if (!hit)
            break;

        uint32_t off = *rcv_nxt - hit->seq;
        size_t   avail = hit->len - off;
        size_t   room = cap - written;
        if (room == 0)
            break; /* caller's buffer is full; leave the rest queued */

        size_t take = avail < room ? avail : room;
        memcpy(out + written, hit->data + off, take);
        written += take;
        *rcv_nxt += (uint32_t)take;

        if (take == avail)
            hit->used = 0; /* fully consumed */
        else
            break; /* partial copy: stop, the slot still holds the remainder */

        /* Retire any slot that now sits entirely behind the receive edge. */
        for (int i = 0; i < TCP_REASM_SEGS; i++) {
            struct reasm_seg *s = &r->segs[i];
            if (s->used && seq_le(seg_end(s), *rcv_nxt))
                s->used = 0;
        }
    }

    return written;
}

int reasm_sack_blocks(const struct reasm *r, uint32_t rcv_nxt,
                      struct tcp_sack_block *out, int max) {
    if (max <= 0)
        return 0;

    /* Collect, then merge by repeatedly absorbing any range that touches or
     * overlaps an existing one. The queue is tiny, so the quadratic pass is
     * cheaper than sorting and far easier to read. */
    struct tcp_sack_block tmp[TCP_REASM_SEGS];
    int n = 0;

    for (int i = 0; i < TCP_REASM_SEGS; i++) {
        const struct reasm_seg *s = &r->segs[i];
        if (!s->used)
            continue;
        if (seq_le(seg_end(s), rcv_nxt))
            continue; /* already delivered */
        tmp[n].start = s->seq;
        tmp[n].end = seg_end(s);
        n++;
    }

    int merged = 1;
    while (merged) {
        merged = 0;
        for (int i = 0; i < n && !merged; i++) {
            for (int j = i + 1; j < n; j++) {
                if (seq_le(tmp[i].start, tmp[j].end) &&
                    seq_le(tmp[j].start, tmp[i].end)) {
                    if (seq_lt(tmp[j].start, tmp[i].start))
                        tmp[i].start = tmp[j].start;
                    if (seq_gt(tmp[j].end, tmp[i].end))
                        tmp[i].end = tmp[j].end;
                    tmp[j] = tmp[n - 1];
                    n--;
                    merged = 1;
                    break;
                }
            }
        }
    }

    int count = n < max ? n : max;
    for (int i = 0; i < count; i++)
        out[i] = tmp[i];
    return count;
}
