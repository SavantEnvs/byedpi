/*
 * Fuzz byedpi's command line: the input is split on NUL bytes into argv[1..] (argv[0] is
 * "ciadpi", at most 64 arguments) and passed to parse_args(), the same function main() calls.
 * This reaches the getopt loop and every option sub-parser: offsets (parse_offset), inline
 * ':'-prefixed data (data_from_str / parse_cform), addresses (get_addr / get_addr_scheme), the
 * --auto / --fake-tls-mod / --mod-http / --tlsrec / --proto lists, groups (add_group) and
 * clear_params().
 *
 * fopen() is mocked to fail (ENOENT) while parse_args() runs, and only then: options that name a file (-H, -j, -l, --udp-fake ...) would
 * otherwise open whatever host path the fuzzer spells ("." or a FIFO), which makes the result depend
 * on the machine, not the input. Their inline ':' form is still parsed here, and the file forms are
 * fuzzed by the hosts and ipset targets with the file content as the input. Outside parse_args()
 * the real fopen() is used, because libFuzzer itself reads the corpus and writes crash artifacts
 * through it (a global mock made every Mayhem run of this target fail before fuzzing).
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "args_common.h"

#define MAX_ARGS 64

static int in_parse_args;

FILE *fopen(const char *path, const char *mode)
{
    if (!in_parse_args) {
        FILE *(*real_fopen)(const char *, const char *) =
            (FILE *(*)(const char *, const char *))dlsym(RTLD_NEXT, "fopen");
        return real_fopen(path, mode);
    }
    errno = ENOENT;
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    char *buf = malloc(size + 1);
    if (!buf) {
        return 0;
    }
    memcpy(buf, data, size);
    buf[size] = 0;

    char *argv[MAX_ARGS + 2];
    int argc = 0;
    argv[argc++] = "ciadpi";
    char *p = buf, *end = buf + size;
    while (p < end && argc <= MAX_ARGS) {
        argv[argc++] = p;
        p += strlen(p) + 1;
    }
    argv[argc] = 0;

    in_parse_args = 1;
    byedpi_run_args(argc, argv);
    in_parse_args = 0;
    free(buf);
    return 0;
}
