/*
 * Known-answer tests for byedpi's parsers (packets.c, and the CLI/hosts/ipset parsers in main.c,
 * linked with -Dmain=ciadpi_main). byedpi ships no test suite; these assert the values its own
 * callers rely on. Prints one "ok <name>" / "FAIL <name>" line per check and a final
 * "selftest: <passed> passed, <failed> failed" line that mayhem/test.sh parses.
 */
#include <getopt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "packets.h"
#include "params.h"
#include "mpool.h"

int parse_args(int argc, char **argv);
void clear_params(char *line, char **argv);
int parse_hosts(struct mphdr *hdr, char *buffer, size_t size);
int parse_ipset(struct mphdr *hdr, char *buffer, size_t size);

static int passed, failed;

static void check(int cond, const char *name)
{
    printf("%s %s\n", cond ? "ok" : "FAIL", name);
    if (cond) passed++; else failed++;
}

static int host_is(const char *h, int len, const char *want)
{
    return h && len == (int)strlen(want) && !memcmp(h, want, len);
}

int main(void)
{
    char *hs = 0;
    uint16_t port = 0;

    /* TLS: the built-in fake ClientHello carries SNI "www.wikipedia.org". */
    check(is_tls_chello(tls_data, sizeof(tls_data)), "tls_chello_builtin");
    int hl = parse_tls(tls_data, sizeof(tls_data), &hs);
    check(host_is(hs, hl, "www.wikipedia.org"), "tls_sni_builtin");
    check(!is_tls_chello("GET / HTTP/1.1\r\n", 16), "tls_chello_rejects_http");

    /* SNI rewrite keeps the record parseable and carries the new host. */
    char *t = malloc(sizeof(tls_data));
    memcpy(t, tls_data, sizeof(tls_data));
    int r = change_tls_sni("example.com", t, sizeof(tls_data), sizeof(tls_data));
    hs = 0;
    hl = parse_tls(t, sizeof(tls_data), &hs);
    check(r == 0 && host_is(hs, hl, "example.com"), "tls_change_sni");
    free(t);

    /* Record split: 5 bytes longer, two records, the first one pos bytes long. */
    t = malloc(sizeof(tls_data) + 5);
    memcpy(t, tls_data, sizeof(tls_data));
    r = part_tls(t, sizeof(tls_data) + 5, sizeof(tls_data), 10);
    check(r == 5 && ANTOHS(t, 3) == 10 && t[15] == 0x16 &&
          ANTOHS(t, 18) == ANTOHS(tls_data, 3) - 10, "tls_part");
    free(t);

    /* HTTP Host parsing. */
    const char req[] = "GET / HTTP/1.1\r\nHost: Example.COM:8080\r\nAccept: */*\r\n\r\n";
    check(is_http(req, sizeof(req) - 1), "http_is_http");
    hs = 0;
    hl = parse_http(req, sizeof(req) - 1, &hs, &port);
    check(host_is(hs, hl, "Example.COM") && port == 8080, "http_host_port"); /* case kept */
    const char req2[] = "POST /x HTTP/1.0\r\nhost: a.b\r\n\r\n";
    hs = 0; port = 0;
    hl = parse_http(req2, sizeof(req2) - 1, &hs, &port);
    check(host_is(hs, hl, "a.b") && port == 80, "http_host_default_port");
    check(!is_http("\x16\x03\x01", 3), "http_rejects_tls");

    /* mod_http --mod-http=h (MH_HMIX) mixes the case of the "Host" header name. */
    char m[sizeof(req)];
    memcpy(m, req, sizeof(req));
    r = mod_http(m, sizeof(req) - 1, MH_HMIX);
    check(r == 0 && !memcmp(m + 16, "hOsT:", 5), "http_mod_hmix");

    /* Redirect detection: a 3xx whose Location is outside the request host's last two labels. */
    const char resp[] = "HTTP/1.1 302 Found\r\nLocation: http://other.net/\r\n\r\n";
    check(is_http_redirect(req, sizeof(req) - 1, resp, sizeof(resp) - 1), "http_redirect_other");
    const char resp2[] = "HTTP/1.1 302 Found\r\nLocation: http://www.example.com/\r\n\r\n";
    const char req3[] = "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
    check(!is_http_redirect(req3, sizeof(req3) - 1, resp2, sizeof(resp2) - 1), "http_redirect_same");

    /* CLI: parse_args fills params. */
    char *argv[] = { "ciadpi", "-i", "127.0.0.2", "-p", "4321", "-N", "--split", "3+s",
                     "-H", ":Example.com  bad_host! foo.org", 0 };
    optind = 0;
    r = parse_args(10, argv);
    check(r == 0 && ntohs(params.laddr.in.sin_port) == 4321 && params.resolve == 0,
          "args_port_nodomain");
    check(r == 0 && params.dp && params.dp->parts_n == 1 && params.dp->parts[0].pos == 3 &&
          params.dp->hosts && params.dp->hosts->count == 2, "args_split_hosts");
    clear_params(0, 0);

    /* ipset: two valid entries, one invalid. */
    struct mphdr *ip = mem_pool(0, CMP_BITS);
    char ips[] = "10.0.0.0/8 nonsense 2001:db8::1";
    r = parse_ipset(ip, ips, sizeof(ips) - 1);
    check(r == 0 && ip->count == 2, "ipset_count");
    mem_destroy(ip);

    printf("selftest: %d passed, %d failed\n", passed, failed);
    return failed != 0;
}
