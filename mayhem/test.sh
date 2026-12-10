#!/usr/bin/env bash
#
# mayhem/test.sh — byedpi ships no test suite, so this runs two known-answer suites that
# mayhem/build.sh built with upstream's normal flags (no sanitizers):
#   * mayhem/build/test/selftest: packets.c parsers/rewriters and the main.c CLI/hosts/ipset parsers
#     against known inputs (asserted hosts, ports, sizes, counts);
#   * mayhem/tests/socks_e2e.py: the real ciadpi binary as a SOCKS5 and HTTP CONNECT proxy on
#     loopback, asserting the exact bytes tunnelled to a local server and back;
#   * `ciadpi --version` prints the version string.
# Emits a CTRF report; exit non-zero iff a test failed.
set -uo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${MAYHEM_JOBS:=$(nproc)}"
: "${SRC:=/mayhem}"
cd "$SRC"

emit_ctrf() {
  local tool="$1" passed="$2" failed="$3" skipped="${4:-0}" pending="${5:-0}" other="${6:-0}"
  local tests=$(( passed + failed + skipped + pending + other ))
  cat > "${CTRF_REPORT:-$SRC/ctrf-report.json}" <<JSON
{
  "results": {
    "tool": { "name": "$tool" },
    "summary": {
      "tests": $tests,
      "passed": $passed,
      "failed": $failed,
      "pending": $pending,
      "skipped": $skipped,
      "other": $other
    }
  }
}
JSON
  printf 'CTRF {"results":{"tool":{"name":"%s"},"summary":{"tests":%d,"passed":%d,"failed":%d,"pending":%d,"skipped":%d,"other":%d}}}\n' \
    "$tool" "$tests" "$passed" "$failed" "$pending" "$skipped" "$other"
  [ "$failed" -eq 0 ]
}

T="$SRC/mayhem/build/test"
for f in "$T/selftest" "$T/ciadpi"; do
  [ -x "$f" ] || { echo "missing $f — run mayhem/build.sh first" >&2; emit_ctrf byedpi-known-answer 0 1; exit 1; }
done

passed=0; failed=0
# Every named check that must report "ok".
SELF_CHECKS="tls_chello_builtin tls_sni_builtin tls_chello_rejects_http tls_change_sni tls_part
  http_is_http http_host_port http_host_default_port http_rejects_tls http_mod_hmix
  http_redirect_other http_redirect_same args_port_nodomain args_split_hosts ipset_count"
E2E_CHECKS="proxy_listens socks5_greeting socks5_connect_reply socks5_tunnel_mod_http
  socks5_tunnel_reply http_connect_reply http_connect_tunnel"

out="$("$T/selftest" 2>&1)"; echo "$out"
for c in $SELF_CHECKS; do
  if grep -qx "ok $c" <<<"$out"; then passed=$((passed+1)); else echo "FAILED: $c"; failed=$((failed+1)); fi
done

out="$(timeout 60 python3 "$SRC/mayhem/tests/socks_e2e.py" "$T/ciadpi" 2>&1)"; echo "$out"
for c in $E2E_CHECKS; do
  if grep -qx "ok $c" <<<"$out"; then passed=$((passed+1)); else echo "FAILED: $c"; failed=$((failed+1)); fi
done

v="$("$T/ciadpi" --version 2>&1)"
if [[ "$v" =~ ^[0-9]+\.[0-9]+ ]]; then passed=$((passed+1)); echo "ok version ($v)"; else failed=$((failed+1)); echo "FAILED: version ($v)"; fi

emit_ctrf byedpi-known-answer "$passed" "$failed"
