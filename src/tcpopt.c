#include "tcpopt.h"

#include <string.h>

#include "net.h" /* htons/htonl for the multi-byte option payloads */

/* ---- parsing --------------------------------------------------------- *
 *
 * The walk below is deliberately defensive. Every iteration re-derives how
 * much space is left and refuses to read a field that does not fit, so a
 * truncated or hostile option list can never read past `opts + len`. Known
 * options additionally have their length checked exactly: a 3-byte MSS option
 * is not "close enough", it is a malformed segment. */

int tcp_opt_parse(const uint8_t *opts, size_t len, struct tcp_options *out) {
    memset(out, 0, sizeof(*out));

    size_t i = 0;
    while (i < len) {
        uint8_t kind = opts[i];

        if (kind == TCPOPT_END)
            break; /* nothing meaningful may follow */
        if (kind == TCPOPT_NOP) {
            i++;
            continue;
        }

        /* Every other kind is TLV, so a length byte must be present. */
        if (i + 1 >= len)
            return -1;
        uint8_t olen = opts[i + 1];

        /* A length under 2 does not even cover the kind and length bytes;
         * honouring it would loop forever. */
        if (olen < 2 || i + olen > len)
            return -1;

        const uint8_t *body = opts + i + 2;
        size_t         blen = (size_t)olen - 2;

        switch (kind) {
        case TCPOPT_MSS:
            if (olen != 4)
                return -1;
            out->has_mss = 1;
            out->mss = (uint16_t)((body[0] << 8) | body[1]);
            break;

        case TCPOPT_WSCALE:
            if (olen != 3)
                return -1;
            out->has_wscale = 1;
            /* RFC 7323 §2.3: clamp rather than reject, and log-worthy but not
             * fatal. A shift above 14 would push the window past 2^30. */
            out->wscale = body[0] > TCP_WSCALE_MAX ? TCP_WSCALE_MAX : body[0];
            break;

        case TCPOPT_SACK_PERM:
            if (olen != 2)
                return -1;
            out->sack_permitted = 1;
            break;

        case TCPOPT_TS:
            if (olen != 10)
                return -1;
            out->has_ts = 1;
            memcpy(&out->tsval, body, 4);
            memcpy(&out->tsecr, body + 4, 4);
            out->tsval = ntohl(out->tsval);
            out->tsecr = ntohl(out->tsecr);
            break;

        case TCPOPT_SACK: {
            /* Blocks are 8 bytes each, so the body must be a multiple of 8
             * and non-empty. Extra blocks beyond what we track are ignored
             * rather than treated as an error. */
            if (blen == 0 || blen % 8 != 0)
                return -1;
            int n = (int)(blen / 8);
            if (n > TCP_MAX_SACK_BLOCKS)
                n = TCP_MAX_SACK_BLOCKS;
            for (int b = 0; b < n; b++) {
                uint32_t s, e;
                memcpy(&s, body + b * 8, 4);
                memcpy(&e, body + b * 8 + 4, 4);
                out->sack[b].start = ntohl(s);
                out->sack[b].end = ntohl(e);
            }
            out->nsack = n;
            break;
        }

        default:
            break; /* unknown kind: skip it by its length */
        }

        i += olen;
    }

    return 0;
}

/* ---- emission -------------------------------------------------------- */

size_t tcp_opt_put_mss(uint8_t *out, size_t cap, uint16_t mss) {
    if (cap < 4)
        return 0;
    out[0] = TCPOPT_MSS;
    out[1] = 4;
    out[2] = (uint8_t)(mss >> 8);
    out[3] = (uint8_t)(mss & 0xff);
    return 4;
}

size_t tcp_opt_put_wscale(uint8_t *out, size_t cap, uint8_t shift) {
    if (cap < 3)
        return 0;
    out[0] = TCPOPT_WSCALE;
    out[1] = 3;
    out[2] = shift > TCP_WSCALE_MAX ? TCP_WSCALE_MAX : shift;
    return 3;
}

size_t tcp_opt_put_sack_perm(uint8_t *out, size_t cap) {
    if (cap < 2)
        return 0;
    out[0] = TCPOPT_SACK_PERM;
    out[1] = 2;
    return 2;
}

size_t tcp_opt_put_ts(uint8_t *out, size_t cap, uint32_t tsval,
                      uint32_t tsecr) {
    if (cap < 10)
        return 0;
    out[0] = TCPOPT_TS;
    out[1] = 10;
    uint32_t v = htonl(tsval), e = htonl(tsecr);
    memcpy(out + 2, &v, 4);
    memcpy(out + 6, &e, 4);
    return 10;
}

size_t tcp_opt_put_sack(uint8_t *out, size_t cap,
                        const struct tcp_sack_block *blocks, int nblocks) {
    if (nblocks <= 0)
        return 0;
    if (nblocks > TCP_MAX_SACK_BLOCKS)
        nblocks = TCP_MAX_SACK_BLOCKS;
    size_t need = 2 + (size_t)nblocks * 8;
    if (cap < need)
        return 0;
    out[0] = TCPOPT_SACK;
    out[1] = (uint8_t)need;
    for (int b = 0; b < nblocks; b++) {
        uint32_t s = htonl(blocks[b].start), e = htonl(blocks[b].end);
        memcpy(out + 2 + b * 8, &s, 4);
        memcpy(out + 2 + b * 8 + 4, &e, 4);
    }
    return need;
}

size_t tcp_opt_pad(uint8_t *out, size_t len, size_t cap) {
    /* Pad with NOPs and terminate with END. When the list already lands on a
     * 4-byte boundary nothing is added: the receiver stops at the end of the
     * option space just as it would at an explicit END. */
    while (len % 4 != 0 && len < cap) {
        /* The byte that lands on the boundary is END; the rest are NOP. */
        out[len] = ((len + 1) % 4 == 0) ? TCPOPT_END : TCPOPT_NOP;
        len++;
    }
    return len;
}
