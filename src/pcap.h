#ifndef USERTCP_PCAP_H
#define USERTCP_PCAP_H

/* Minimal pcap writer for debugging. Writes classic pcap (not pcapng) with
 * LINKTYPE_RAW (101) so each record is a bare IPv4 packet — matching what
 * the stack sends and receives on the TUN. */

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

struct pcap_writer {
    FILE *fp;
};

/* Open `path` for writing and emit the global pcap header.
 * Returns 0 on success, -1 on error. */
int pcap_open(struct pcap_writer *w, const char *path);

/* Append one packet with a millisecond timestamp (since arbitrary epoch). */
void pcap_write(struct pcap_writer *w, const uint8_t *pkt, size_t len,
                uint32_t ts_ms);

void pcap_close(struct pcap_writer *w);

#endif /* USERTCP_PCAP_H */
