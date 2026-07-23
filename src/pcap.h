#ifndef USERTCP_PCAP_H
#define USERTCP_PCAP_H

/* Packet capture in the classic libpcap file format.
 *
 * Debugging a stack you wrote yourself by reading hex dumps gets old fast.
 * Writing every packet to a .pcap instead means Wireshark's dissector — which
 * is not the code under test — renders your segments, flags the checksums it
 * thinks are wrong, and draws the sequence-number graph for you. When your
 * stack and Wireshark disagree about a segment, Wireshark is right.
 *
 * The format is small enough to emit directly: a 24-byte file header followed
 * by a 16-byte record header per packet. No libpcap dependency. The link type
 * is LINKTYPE_RAW, meaning each record is a bare IPv4 packet with no Ethernet
 * framing, which is exactly what a layer-3 TUN device carries. */

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#define PCAP_LINKTYPE_RAW 101

struct pcap_writer {
    FILE *fp;
    int   failed; /* a write error latches here; further writes are no-ops */
};

/* Open `path` for writing and emit the file header. Returns 0 on success,
 * -1 if the file could not be created. */
int pcap_open(struct pcap_writer *w, const char *path);

/* Append one raw IPv4 packet, timestamped at `ms` milliseconds since the
 * capture's epoch. Safe to call on a writer that was never opened. */
void pcap_write(struct pcap_writer *w, uint32_t ms, const uint8_t *pkt,
                size_t len);

/* Flush and close. Safe to call twice or on an unopened writer. */
void pcap_close(struct pcap_writer *w);

#endif /* USERTCP_PCAP_H */
