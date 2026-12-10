#!/usr/bin/env python3
"""End-to-end check of the ciadpi binary: start it as a SOCKS5 / HTTP CONNECT proxy on loopback
with desync options, tunnel a request to a local echo server through it, and assert the bytes the
server received and the bytes the client got back. Prints "ok <name>" / "FAIL <name>" lines."""
import socket
import subprocess
import sys
import threading
import time

ciadpi = sys.argv[1]
results = []


def check(cond, name):
    results.append(bool(cond))
    print(("ok " if cond else "FAIL ") + name, flush=True)


def recv_exact(s, n):
    b = b""
    while len(b) < n:
        c = s.recv(n - len(b))
        if not c:
            break
        b += c
    return b


srv = socket.socket()
srv.bind(("127.0.0.1", 0))
srv.listen(8)
srv_port = srv.getsockname()[1]
received = []


def echo():
    while True:
        c, _ = srv.accept()
        data = b""
        while not data.endswith(b"\r\n\r\n"):
            chunk = c.recv(4096)
            if not chunk:
                break
            data += chunk
        received.append(data)
        c.sendall(b"ECHO:" + data)
        c.close()


threading.Thread(target=echo, daemon=True).start()

p = socket.socket()
p.bind(("127.0.0.1", 0))
proxy_port = p.getsockname()[1]
p.close()
proc = subprocess.Popen([ciadpi, "-i", "socks://127.0.0.1", "-i", "http://127.0.0.1",
                         "-p", str(proxy_port), "-N", "-s", "1+s", "-M", "h"],
                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
try:
    up = False
    for _ in range(100):
        try:
            socket.create_connection(("127.0.0.1", proxy_port), timeout=1).close()
            up = True
            break
        except OSError:
            time.sleep(0.05)
    check(up, "proxy_listens")

    req = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
    try:
        s = socket.create_connection(("127.0.0.1", proxy_port), timeout=5)
        s.sendall(b"\x05\x01\x00")
        check(recv_exact(s, 2) == b"\x05\x00", "socks5_greeting")
        s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") + srv_port.to_bytes(2, "big"))
        rep = recv_exact(s, 10)
        check(rep[:2] == b"\x05\x00", "socks5_connect_reply")
        s.sendall(req)
        back = recv_exact(s, 5 + len(req))
        s.close()
        # --mod-http=h mixes the case of the Host header name; the split must not lose bytes.
        check(len(received) == 1 and received[0] == req.replace(b"Host:", b"hOsT:"), "socks5_tunnel_mod_http")
        check(back == b"ECHO:" + received[0] if received else False, "socks5_tunnel_reply")
    except OSError as e:
        print("error:", e)
        check(False, "socks5_tunnel")

    try:
        s = socket.create_connection(("127.0.0.1", proxy_port), timeout=5)
        s.sendall(b"CONNECT 127.0.0.1:%d HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n\r\n" % (srv_port, srv_port))
        rep = b""
        while not rep.endswith(b"\r\n\r\n"):
            c = s.recv(1)
            if not c:
                break
            rep += c
        check(rep.startswith(b"HTTP/1.1 200"), "http_connect_reply")
        s.sendall(b"X\r\n\r\n")
        back = recv_exact(s, 10)
        s.close()
        check(back == b"ECHO:X\r\n\r\n", "http_connect_tunnel")
    except OSError as e:
        print("error:", e)
        check(False, "http_connect")
finally:
    proc.terminate()
    proc.wait()

print("e2e: %d passed, %d failed" % (results.count(True), results.count(False)))
