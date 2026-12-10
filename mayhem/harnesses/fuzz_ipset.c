/*
 * Fuzz the --ipset list (-j <file>): ftob() reads the file, parse_ipset() splits it into tokens, parse_ip() reads each IPv4/IPv6 address and CIDR prefix, and mpool.c inserts it keyed by prefix bits.
 * The input is written to a temporary file and loaded the way an operator loads it:
 * parse_args({"ciadpi", "-j", <file>}).
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "args_common.h"

static char path[4096];

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (!path[0]) {
        const char *tmp = getenv("TMPDIR");
        snprintf(path, sizeof(path), "%s/byedpi-ipset-XXXXXX", tmp && *tmp ? tmp : "/tmp");
        int fd = mkstemp(path);
        if (fd < 0) {
            abort();
        }
        close(fd);
    }
    FILE *f = fopen(path, "wb");
    if (!f) {
        abort();
    }
    if (size && fwrite(data, 1, size, f) != size) {
        abort();
    }
    fclose(f);

    char *argv[] = { "ciadpi", "-j", path, 0 };
    byedpi_run_args(3, argv);
    return 0;
}
