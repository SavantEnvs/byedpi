/*
 * Fuzz the running ciadpi proxy end to end, over loopback.
 *
 * Once per process, the harness configures ciadpi through its real CLI parser (parse_args, main.c
 * built with -Dmain=ciadpi_main), runs init(), opens the listener with listen_socket() and runs
 * start_event_loop() -- the body of run() minus its SIGINT/SIGTERM handlers, which belong to the
 * fuzzer -- in a thread. The listener speaks SOCKS4, SOCKS5 (incl. UDP ASSOCIATE), HTTP CONNECT and
 * shadowsocks; `-C tcp://127.0.0.1:<sink>` sends every outgoing connection to a local sink thread,
 * so the fuzzer never reaches the network and DNS is off (-N). The desync options (split, disorder,
 * OOB, TLS record split, HTTP header mangling) make every first payload go through desync.c's
 * tamp()/desync() and the packets.c rewriters.
 *
 * Input: 2-byte big-endian length L, then L bytes the sink answers with (the "server" response,
 * which extend.c inspects), then the client stream as chunks of [1-byte length][bytes]. Each chunk
 * is sent, then the harness waits until the proxy has read it (its accepted socket's receive queue
 * is empty) or closed the connection, so the proxy sees the chunks as separate reads, the way a
 * SOCKS client sends greeting, request and payload. Then the client half-closes and reads until
 * the proxy closes the connection.
 *
 * State kept across inputs: the event loop, its pools and ciadpi's params. Each input's connection
 * is torn down before the next starts; no cache-writing options (--auto, --cache-file) are set.
 */
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>
#include <getopt.h>

#include "params.h"
#include "proxy.h"

int parse_args(int argc, char **argv);
int init(void);

static uint16_t proxy_port;
static pthread_mutex_t resp_lock = PTHREAD_MUTEX_INITIALIZER;
static uint8_t resp_data[65536];
static size_t resp_len;

static int loopback_listener(uint16_t *port)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) abort();
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in a = { .sin_family = AF_INET };
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t al = sizeof(a);
    if (bind(fd, (struct sockaddr *)&a, sizeof(a)) || listen(fd, 64) ||
            getsockname(fd, (struct sockaddr *)&a, &al)) {
        abort();
    }
    *port = ntohs(a.sin_port);
    return fd;
}

/* One upstream connection: read the first data, answer with the input's response, then drain
 * until ciadpi closes. */
static void *sink_conn(void *arg)
{
    int fd = (int)(intptr_t)arg;
    uint8_t buf[65536];
    pthread_mutex_lock(&resp_lock);
    size_t n = resp_len;
    uint8_t *r = malloc(n ? n : 1);
    memcpy(r, resp_data, n);
    pthread_mutex_unlock(&resp_lock);

    ssize_t got = recv(fd, buf, sizeof(buf), 0);
    if (got > 0 && n) {
        send(fd, r, n, MSG_NOSIGNAL);
    }
    while (got > 0) {
        got = recv(fd, buf, sizeof(buf), 0);
    }
    free(r);
    close(fd);
    return 0;
}

static void *sink_main(void *arg)
{
    int lfd = (int)(intptr_t)arg;
    for (;;) {
        int fd = accept(lfd, 0, 0);
        if (fd < 0) continue;
        pthread_t t;
        if (pthread_create(&t, 0, sink_conn, (void *)(intptr_t)fd)) {
            close(fd);
            continue;
        }
        pthread_detach(t);
    }
    return 0;
}

static void *proxy_main(void *arg)
{
    start_event_loop((int)(intptr_t)arg);
    abort(); /* the loop only returns on a fatal pool error */
    return 0;
}

static void setup(void)
{
    uint16_t sink_port;
    int sink_fd = loopback_listener(&sink_port);
    char conn_to[64];
    snprintf(conn_to, sizeof(conn_to), "tcp://127.0.0.1:%u", sink_port);

    char *argv[] = {
        "ciadpi", "-i", "socks://127.0.0.1", "-i", "http://127.0.0.1", "-i", "ss://127.0.0.1",
        "-p", "1080", "-N", "-c", "64",
        "-C", conn_to,
        "-s", "1+s", "-d", "3+h", "-o", "2", "-r", "1+s", "-r", "5+h", "-M", "h,d,r",
        "-m", "3",
        0
    };
    int argc = sizeof(argv) / sizeof(*argv) - 1;
    optind = 0;
    if (parse_args(argc, argv) || init() < 0) {
        fprintf(stderr, "fuzz_proxy: ciadpi setup failed\n");
        abort();
    }
    signal(SIGPIPE, SIG_IGN);

    params.laddr.in.sin_port = 0;
    int lfd = listen_socket(&params.laddr);
    if (lfd < 0) abort();
    struct sockaddr_in a;
    socklen_t al = sizeof(a);
    if (getsockname(lfd, (struct sockaddr *)&a, &al)) abort();
    proxy_port = ntohs(a.sin_port);

    pthread_t t;
    if (pthread_create(&t, 0, sink_main, (void *)(intptr_t)sink_fd) ||
            pthread_create(&t, 0, proxy_main, (void *)(intptr_t)lfd)) {
        abort();
    }
}

/* The proxy's end of our connection (same process): the socket whose peer is our local address. */
static int proxy_side_fd(const struct sockaddr_in *local)
{
    for (int fd = 3; fd < 1024; fd++) {
        struct sockaddr_in p, s;
        socklen_t pl = sizeof(p), sl = sizeof(s);
        if (getpeername(fd, (struct sockaddr *)&p, &pl) || p.sin_family != AF_INET) continue;
        if (p.sin_port != local->sin_port || p.sin_addr.s_addr != local->sin_addr.s_addr) continue;
        if (getsockname(fd, (struct sockaddr *)&s, &sl) || ntohs(s.sin_port) != proxy_port) continue;
        return fd;
    }
    return -1;
}

/* Wait until the proxy has read everything we sent, or has closed the connection.
 * Returns -1 once the connection is gone. */
static int wait_consumed(int cfd, const struct sockaddr_in *local)
{
    for (;;) {
        /* Discard the proxy's replies so far; EOF or an error means it closed the connection. */
        char c[4096];
        ssize_t r;
        while ((r = recv(cfd, c, sizeof(c), MSG_DONTWAIT)) > 0) {}
        if (r == 0 || (errno != EAGAIN && errno != EWOULDBLOCK)) {
            return -1;
        }
        int pfd = proxy_side_fd(local);
        int q = 0;
        if (pfd >= 0 && !ioctl(pfd, FIONREAD, &q) && q == 0) {
            return 0;
        }
        sched_yield();
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static int ready;
    if (!ready) {
        setup();
        ready = 1;
    }
    if (size < 2) {
        return 0;
    }
    size_t rl = ((size_t)data[0] << 8) | data[1];
    data += 2; size -= 2;
    if (rl > size) rl = size;
    pthread_mutex_lock(&resp_lock);
    memcpy(resp_data, data, rl);
    resp_len = rl;
    pthread_mutex_unlock(&resp_lock);
    data += rl; size -= rl;

    int cfd = socket(AF_INET, SOCK_STREAM, 0);
    if (cfd < 0) abort();
    int one = 1;
    setsockopt(cfd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    struct sockaddr_in pa = { .sin_family = AF_INET, .sin_port = htons(proxy_port) };
    pa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (connect(cfd, (struct sockaddr *)&pa, sizeof(pa))) abort();
    struct sockaddr_in local;
    socklen_t ll = sizeof(local);
    getsockname(cfd, (struct sockaddr *)&local, &ll);

    while (size) {
        size_t n = data[0];
        data++; size--;
        if (n > size) n = size;
        if (n && send(cfd, data, n, MSG_NOSIGNAL) != (ssize_t)n) break;
        data += n; size -= n;
        if (wait_consumed(cfd, &local)) break;
    }
    shutdown(cfd, SHUT_WR);
    char buf[4096];
    while (recv(cfd, buf, sizeof(buf), 0) > 0) {}
    close(cfd);
    return 0;
}
