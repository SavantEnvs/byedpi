#!/usr/bin/env bash
#
# mayhem/build.sh — build byedpi's fuzz harnesses (sanitized) and its test binaries (normal flags).
# Runs in the commit image as `mayhem` in /mayhem; re-runnable and offline (no dependencies).
set -euo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${STANDALONE_FUZZ_MAIN:=/opt/mayhem/StandaloneFuzzTargetMain.c}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
: "${SRC:=/mayhem}"
export SANITIZER_FLAGS DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS

cd "$SRC"

# Upstream's own flags (Makefile): -D_DEFAULT_SOURCE -I. -std=c99. main.c is built with
# -Dmain=ciadpi_main for the harnesses so parse_args()/clear_params() link next to libFuzzer's main.
UP_FLAGS="-D_DEFAULT_SOURCE -I$SRC -std=c99"
SOURCES="packets.c main.c conev.c proxy.c desync.c mpool.c extend.c"
B="$SRC/mayhem/build"
mkdir -p "$B/san" "$B/sa" "$B/test"

# 1) The project, sanitized + DWARF-3 (instrumented for the fuzzer).
for s in $SOURCES; do
  extra=""
  [ "$s" = main.c ] && extra="-Dmain=ciadpi_main"
  $CC $UP_FLAGS -O1 $SANITIZER_FLAGS $DEBUG_FLAGS -fsanitize=fuzzer-no-link $extra \
      -c "$SRC/$s" -o "$B/san/${s%.c}.o"
  $CC $UP_FLAGS -O1 $SANITIZER_FLAGS $DEBUG_FLAGS $extra -c "$SRC/$s" -o "$B/sa/${s%.c}.o"
done
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$SRC/mayhem/lsan_off.c" -o "$B/san/lsan_off.o"
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$B/san/standalone_main.o"

# 2) Harnesses: libFuzzer binary + run-once standalone reproducer each.
build_harness() {
  local name="$1" objs="$2"
  $CC $UP_FLAGS -O1 $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE \
      "$SRC/mayhem/harnesses/$name.c" ${objs//@/san} "$B/san/lsan_off.o" -lpthread -lm \
      -o "$SRC/$name"
  $CC $UP_FLAGS -O1 $SANITIZER_FLAGS $DEBUG_FLAGS \
      "$SRC/mayhem/harnesses/$name.c" "$B/san/standalone_main.o" ${objs//@/sa} "$B/san/lsan_off.o" \
      -lpthread -lm -o "$SRC/$name-standalone"
}
PKT="$B/@/packets.o"
ALL=""
for s in $SOURCES; do ALL="$ALL $B/@/${s%.c}.o"; done
build_harness fuzz_packets  "$PKT"
build_harness fuzz_response "$PKT"
build_harness fuzz_args     "$ALL"
build_harness fuzz_hosts    "$ALL"
build_harness fuzz_ipset    "$ALL"
build_harness fuzz_proxy    "$ALL"

# 3) Test binaries with upstream's NORMAL flags: ciadpi itself (via upstream's Makefile, objects
#    kept out of the tree in mayhem/build/test) and the known-answer selftest.
TFLAGS="-O2 $COVERAGE_FLAGS"
TOBJS=""
for s in $SOURCES; do
  [ "$s" = main.c ] && continue
  env -u CFLAGS $CC $UP_FLAGS $TFLAGS -c "$SRC/$s" -o "$B/test/${s%.c}.o"
  TOBJS="$TOBJS $B/test/${s%.c}.o"
done
$CC $UP_FLAGS $TFLAGS -c "$SRC/main.c" -o "$B/test/main.o"
$CC $UP_FLAGS $TFLAGS -Dmain=ciadpi_main -c "$SRC/main.c" -o "$B/test/main_lib.o"
$CC $TFLAGS $TOBJS "$B/test/main.o" -o "$B/test/ciadpi"
$CC $UP_FLAGS $TFLAGS "$SRC/mayhem/tests/selftest.c" $TOBJS "$B/test/main_lib.o" -o "$B/test/selftest"
echo "build.sh: done"
