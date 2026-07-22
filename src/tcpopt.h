#ifndef USERTCP_TCPOPT_H
#define USERTCP_TCPOPT_H

/* TCP option parsing and emission.
 *
 * Options live between the fixed 20-byte header and the payload, in the space
 * the data offset field accounts for. The format is a byte-oriented TLV list
 * with two one-byte exceptions (END and NOP), which makes it a classic source
 * of parser bugs: every length field comes off the wire and must be bounded
 * against what is actually there before it is trusted. This module is kept
 * separate from tcp.c precisely so it can be hammered directly by tests with
 * malformed input.
 *
 * Nothing here allocates or touches connection state — it is pure byte
 * manipulation over a caller-provided buffer. */

#include <stddef.h>
#include <stdint.h>

/* Option kinds (IANA "TCP Option Kind Numbers"). */
#define TCPOPT_END       0 /* end of option list                           */
#define TCPOPT_NOP       1 /* padding, used to 4-byte-align what follows   */
#define TCPOPT_MSS       2 /* RFC 9293 §3.2   — SYN only, len 4            */
#define TCPOPT_WSCALE    3 /* RFC 7323 §2     — SYN only, len 3            */
#define TCPOPT_SACK_PERM 4 /* RFC 2018 §2     — SYN only, len 2            */
#define TCPOPT_SACK      5 /* RFC 2018 §3     — len 2 + 8*blocks           */
#define TCPOPT_TS        8 /* RFC 7323 §3     — len 10                     */

/* RFC 7323 §2.3 caps the shift count; a peer asking for more is clamped. */
#define TCP_WSCALE_MAX 14

/* Four blocks is the most that fits alongside a timestamp option in the
 * 40-byte option space (RFC 2018 §3). */
#define TCP_MAX_SACK_BLOCKS 4

/* The largest option block this stack ever emits: MSS(4) + SACK-permitted(2)
 * + window scale(3) + timestamps(10) plus alignment padding. Rounded up to a
 * 4-byte boundary and bounded by the 40 bytes the data offset can address. */
#define TCP_MAX_OPT_LEN 40

struct tcp_sack_block {
    uint32_t start; /* first sequence number of the block          */
    uint32_t end;   /* one past the last sequence number           */
};

/* Everything this stack understands from one segment's option list. Fields
 * are only meaningful when the matching has_* flag is set. */
struct tcp_options {
    int      has_mss;
    uint16_t mss;

    int      has_wscale;
    uint8_t  wscale; /* already clamped to TCP_WSCALE_MAX */

    int      sack_permitted;

    int      has_ts;
    uint32_t tsval;
    uint32_t tsecr;

    int                   nsack;
    struct tcp_sack_block sack[TCP_MAX_SACK_BLOCKS];
};

/* Parse `len` bytes of option space into `out` (which is zeroed first).
 *
 * Returns 0 if the list is well formed, -1 if it is malformed — a length byte
 * that runs off the end, a self-referentially short length, or a known option
 * carrying the wrong length. A malformed list is a protocol violation and the
 * caller should drop the segment rather than act on a half-parsed result.
 * Unknown option kinds are skipped by their length, as required, so a peer
 * using an extension we do not implement still interoperates. */
int tcp_opt_parse(const uint8_t *opts, size_t len, struct tcp_options *out);

/* Emitters. Each appends one option at `out` and returns the number of bytes
 * written, or 0 if `cap` cannot hold it. They never write a partial option. */
size_t tcp_opt_put_mss(uint8_t *out, size_t cap, uint16_t mss);
size_t tcp_opt_put_wscale(uint8_t *out, size_t cap, uint8_t shift);
size_t tcp_opt_put_sack_perm(uint8_t *out, size_t cap);
size_t tcp_opt_put_ts(uint8_t *out, size_t cap, uint32_t tsval, uint32_t tsecr);
size_t tcp_opt_put_sack(uint8_t *out, size_t cap,
                        const struct tcp_sack_block *blocks, int nblocks);

/* Pad `len` bytes of options out to a 4-byte boundary with NOPs followed by a
 * single END, as the data offset counts whole 32-bit words. Returns the padded
 * length. `cap` must have room for up to 3 extra bytes. */
size_t tcp_opt_pad(uint8_t *out, size_t len, size_t cap);

#endif /* USERTCP_TCPOPT_H */
