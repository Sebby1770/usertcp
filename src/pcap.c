#include "pcap.h"

#include <string.h>

/* Fields are written in native byte order. The magic number is what tells a
 * reader which order that was: a reader seeing 0xd4c3b2a1 knows it must swap
 * every subsequent field. This is why the format needs no endianness flag. */
#define PCAP_MAGIC        0xa1b2c3d4u
#define PCAP_VERSION_MAJOR 2
#define PCAP_VERSION_MINOR 4
#define PCAP_SNAPLEN      65535u

static int put_u32(FILE *fp, uint32_t v) {
    return fwrite(&v, sizeof(v), 1, fp) == 1 ? 0 : -1;
}

static int put_u16(FILE *fp, uint16_t v) {
    return fwrite(&v, sizeof(v), 1, fp) == 1 ? 0 : -1;
}

int pcap_open(struct pcap_writer *w, const char *path) {
    memset(w, 0, sizeof(*w));
    w->fp = fopen(path, "wb");
    if (!w->fp)
        return -1;

    int rc = 0;
    rc |= put_u32(w->fp, PCAP_MAGIC);
    rc |= put_u16(w->fp, PCAP_VERSION_MAJOR);
    rc |= put_u16(w->fp, PCAP_VERSION_MINOR);
    rc |= put_u32(w->fp, 0);             /* thiszone: timestamps are UTC   */
    rc |= put_u32(w->fp, 0);             /* sigfigs: unused in practice    */
    rc |= put_u32(w->fp, PCAP_SNAPLEN);
    rc |= put_u32(w->fp, PCAP_LINKTYPE_RAW);

    if (rc != 0) {
        fclose(w->fp);
        w->fp = NULL;
        return -1;
    }
    return 0;
}

void pcap_write(struct pcap_writer *w, uint32_t ms, const uint8_t *pkt,
                size_t len) {
    if (!w->fp || w->failed)
        return;

    uint32_t incl = (uint32_t)len;
    if (incl > PCAP_SNAPLEN)
        incl = PCAP_SNAPLEN;

    int rc = 0;
    rc |= put_u32(w->fp, ms / 1000u);          /* seconds      */
    rc |= put_u32(w->fp, (ms % 1000u) * 1000u); /* microseconds */
    rc |= put_u32(w->fp, incl);                /* bytes captured */
    rc |= put_u32(w->fp, (uint32_t)len);       /* bytes on the wire */
    if (rc == 0 && fwrite(pkt, 1, incl, w->fp) != incl)
        rc = -1;

    if (rc != 0)
        w->failed = 1;
}

void pcap_close(struct pcap_writer *w) {
    if (w->fp) {
        fclose(w->fp);
        w->fp = NULL;
    }
}
