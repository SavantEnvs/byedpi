/*
 * Shared driver for the targets that go through byedpi's real CLI entry point, parse_args()
 * in main.c (built with -Dmain=ciadpi_main so its main() does not clash with libFuzzer's).
 *
 * State kept across inputs, and why it is safe:
 *   - `params` (the global configuration parse_args fills) is saved once, before the first input,
 *     and restored before every parse_args() call; clear_params() frees what parse_args allocated.
 *   - getopt's `optind` is reset to 0 before each call, which makes glibc re-initialise getopt.
 *   - params.pid_file is cleared before clear_params(): clear_params() unlink()s the --pidfile path
 *     (it was written by init(), which a fuzz input never reaches), and the fuzzer must not delete
 *     files it names. That is the only environment mocking; parse_args itself is unmodified.
 */
#ifndef BYEDPI_ARGS_COMMON_H
#define BYEDPI_ARGS_COMMON_H

#include <getopt.h>
#include <string.h>

#include "params.h"

int parse_args(int argc, char **argv);
void clear_params(char *line, char **argv);

static struct params byedpi_initial_params;
static int byedpi_saved;

static int byedpi_run_args(int argc, char **argv)
{
    if (!byedpi_saved) {
        memcpy(&byedpi_initial_params, &params, sizeof(params));
        byedpi_saved = 1;
    }
    memcpy(&params, &byedpi_initial_params, sizeof(params));
    optind = 0;
    opterr = 0;
    int r = parse_args(argc, argv);
    params.pid_file = 0;
    clear_params(0, 0);
    return r;
}

#endif
