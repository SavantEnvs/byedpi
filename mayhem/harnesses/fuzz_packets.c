/*
 * Fuzz the client-request side of packets.c: the parsers byedpi runs on the first payload a
 * proxy client sends (TLS ClientHello / SNI walk, HTTP Host), then one of the rewriters desync.c
 * applies to it (mod_http, part_tls, randomize_tls, change_tls_sni).
 *
 * Input layout: byte 0 picks the rewriter, bytes 1-2 are a big-endian position / size parameter,
 * the rest is the payload. Every call keeps the contract its caller in desync.c keeps:
 *   - mod_http(buf, n, m): m is a combination of MH_HMIX|MH_SPACE|MH_DMIX (tamp()).
 *   - part_tls(buf, bsize, n, pos): bsize is the buffer capacity, >= n + 5 (tamp() passes bfsize).
 *   - change_tls_sni(host, buf, n, nn): 0 < nn <= n, buffer capacity >= n (get_tcp_fake()).
 *   - randomize_tls(buf, n): n is the buffer size (get_tcp_fake()).
 */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "packets.h"

static const char *const hosts[] = {
    "a", "example.com", "www.very-long-host-name-used-for-the-sni-rewrite.example.org", ""
};

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 3) {
        return 0;
    }
    uint8_t sel = data[0];
    unsigned param = ((unsigned)data[1] << 8) | data[2];
    data += 3;
    size -= 3;

    /* Exact-size copy for the read-only parsers so ASan sees any overread. */
    char *ro = malloc(size ? size : 1);
    if (!ro) {
        return 0;
    }
    memcpy(ro, data, size);

    char *hs = 0;
    uint16_t port = 0;
    volatile int sink = 0;
    sink += is_tls_chello(ro, size);
    sink += parse_tls(ro, size, &hs);
    sink += is_http(ro, size);
    sink += parse_http(ro, size, &hs, &port);
    sink += parse_http(ro, size, &hs, 0);
    free(ro);

    /* The rewriters get a buffer with spare capacity, as desync.c gives them. */
    size_t cap = size + 64;
    char *buf = malloc(cap);
    if (!buf) {
        return 0;
    }
    memcpy(buf, data, size);

    switch (sel % 4) {
    case 0:
        sink += mod_http(buf, size, (sel >> 2) & (MH_HMIX | MH_SPACE | MH_DMIX));
        break;
    case 1:
        sink += part_tls(buf, cap, size, (long)param);
        break;
    case 2:
        randomize_tls(buf, size);
        break;
    case 3: {
        if (size == 0) {
            break;
        }
        ssize_t nn = (ssize_t)(param % size) + 1;
        sink += change_tls_sni(hosts[(sel >> 2) % 4], buf, size, nn);
        break;
    }
    }
    (void)sink;
    free(buf);
    return 0;
}
