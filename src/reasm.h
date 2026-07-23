#ifndef USERTCP_REASM_H
#define USERTCP_REASM_H

/* Out-of-order segment reassembly.
 *
 * A TCP receiver may not assume segments arrive in order: the network is free
 * to reorder, duplicate, and drop them. Anything that arrives above rcv_nxt is
 * parked here until the hole in front of it is filled, at which point the
 * whole run becomes deliverable in one go.
 *
 * The queue is a fixed array of segment slots, so like the rest of the engine
 * it never allocates. When it fills up the newest segment is simply dropped —
 * that is always safe, because an unacknowledged segment is retransmitted.
 *
 * Overlap is the fiddly part and is handled on the way in: a segment is
 * trimmed against rcv_nxt before it is stored, so the queue never holds bytes
 * the receiver has already accepted. Partial overlap between two queued
 * segments is resolved on the way out instead, by copying only the bytes that
 * sit at or after the current rcv_nxt. */

#include <stddef.h>
#include <stdint.h>

#include "tcpopt.h" /* struct tcp_sack_block */

/* Slots in the queue. Each holds at most one MSS of payload. Sixteen is
 * generous for a learning stack: it covers a full window's worth of holes at
 * the small windows the simulator exercises without bloating tcp_conn. */
#define TCP_REASM_SEGS 16
#define TCP_REASM_SEG_LEN 1400 /* must be >= TCP_MSS */

struct reasm_seg {
    int      used;
    uint32_t seq; /* sequence number of data[0] */
    uint16_t len;
    uint8_t  data[TCP_REASM_SEG_LEN];
};

struct reasm {
    struct reasm_seg segs[TCP_REASM_SEGS];
};

/* Drop everything. */
void reasm_reset(struct reasm *r);

/* Number of occupied slots — used by tests and the stats dump. */
int reasm_count(const struct reasm *r);

/* Queue an out-of-order segment.
 *
 * `rcv_nxt` is the receiver's next expected sequence number; bytes at or below
 * it are already delivered and are trimmed off the front. Segments entirely
 * below rcv_nxt, and exact duplicates of something already queued, are
 * discarded as a no-op.
 *
 * Returns 1 if anything was stored, 0 if the segment was redundant, and -1 if
 * the queue is full (the caller should drop the segment and rely on the
 * peer's retransmission). */
int reasm_insert(struct reasm *r, uint32_t rcv_nxt, uint32_t seq,
                 const uint8_t *data, size_t len);

/* Copy out the run of bytes that is now contiguous with `*rcv_nxt`, advancing
 * `*rcv_nxt` past them and freeing the slots consumed. Returns the number of
 * bytes written to `out`, which is bounded by `cap`; a short copy simply
 * leaves the remainder queued for the next call. */
size_t reasm_pop(struct reasm *r, uint32_t *rcv_nxt, uint8_t *out, size_t cap);

/* Describe the queued ranges as merged SACK blocks, most recent first as
 * RFC 2018 §4 recommends. Returns the number of blocks written. */
int reasm_sack_blocks(const struct reasm *r, uint32_t rcv_nxt,
                      struct tcp_sack_block *out, int max);

#endif /* USERTCP_REASM_H */
