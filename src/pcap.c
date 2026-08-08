#include "pcap.h"

#include <stdio.h>
#include <string.h>

/* Classic libpcap global header (24 bytes). LINKTYPE_RAW = 101: packet
 * payload starts with an IPv4/IPv6 header (no link-layer header). */
#define PCAP_MAGIC       0xa1b2c3d4u
#define PCAP_VERSION_MAJ 2
#define PCAP_VERSION_MIN 4
#define PCAP_SNAPLEN     65535u
#define PCAP_LINKTYPE_RAW 101u

#pragma pack(push, 1)
struct pcap_file_hdr {
    uint32_t magic;
    uint16_t version_major;
    uint16_t version_minor;
    int32_t  thiszone;
    uint32_t sigfigs;
    uint32_t snaplen;
    uint32_t network;
};

struct pcap_pkthdr {
    uint32_t ts_sec;
    uint32_t ts_usec;
    uint32_t incl_len;
    uint32_t orig_len;
};
#pragma pack(pop)

int pcap_open(struct pcap_writer *w, const char *path) {
    if (!w || !path)
        return -1;
    memset(w, 0, sizeof(*w));
    w->fp = fopen(path, "wb");
    if (!w->fp)
        return -1;

    struct pcap_file_hdr hdr = {
        .magic = PCAP_MAGIC,
        .version_major = PCAP_VERSION_MAJ,
        .version_minor = PCAP_VERSION_MIN,
        .thiszone = 0,
        .sigfigs = 0,
        .snaplen = PCAP_SNAPLEN,
        .network = PCAP_LINKTYPE_RAW,
    };
    if (fwrite(&hdr, sizeof(hdr), 1, w->fp) != 1) {
        fclose(w->fp);
        w->fp = NULL;
        return -1;
    }
    return 0;
}

void pcap_write(struct pcap_writer *w, const uint8_t *pkt, size_t len,
                uint32_t ts_ms) {
    if (!w || !w->fp || !pkt || len == 0)
        return;
    if (len > PCAP_SNAPLEN)
        len = PCAP_SNAPLEN;

    struct pcap_pkthdr ph = {
        .ts_sec = ts_ms / 1000u,
        .ts_usec = (ts_ms % 1000u) * 1000u,
        .incl_len = (uint32_t)len,
        .orig_len = (uint32_t)len,
    };
    if (fwrite(&ph, sizeof(ph), 1, w->fp) != 1)
        return;
    (void)fwrite(pkt, 1, len, w->fp);
}

void pcap_close(struct pcap_writer *w) {
    if (!w || !w->fp)
        return;
    fclose(w->fp);
    w->fp = NULL;
}
