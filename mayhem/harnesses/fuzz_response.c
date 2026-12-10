/*
 * Fuzz the server-response side of packets.c: the checks extend.c's on_response() runs on the
 * first bytes a remote server sends back, against the request the client sent (auto-detection of
 * HTTP redirects and TLS session-id mismatches / ServerHello).
 *
 * Input layout: 2-byte big-endian request length, the request, then the response. Each is copied
 * into an exact-size heap buffer.
 */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "packets.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 2) {
        return 0;
    }
    size_t qn = ((size_t)data[0] << 8) | data[1];
    data += 2;
    size -= 2;
    if (qn > size) {
        qn = size;
    }
    size_t sn = size - qn;

    char *req = malloc(qn ? qn : 1);
    char *resp = malloc(sn ? sn : 1);
    if (!req || !resp) {
        free(req);
        free(resp);
        return 0;
    }
    memcpy(req, data, qn);
    memcpy(resp, data + qn, sn);

    volatile int sink = 0;
    sink += is_tls_shello(resp, sn);
    sink += is_http_redirect(req, qn, resp, sn);
    sink += neq_tls_sid(req, qn, resp, sn);
    (void)sink;

    free(req);
    free(resp);
    return 0;
}
