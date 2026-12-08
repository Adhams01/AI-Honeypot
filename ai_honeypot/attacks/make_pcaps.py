"""Reconstruct reference packet captures for representative honeypot exchanges.

These are SYNTHETIC reconstructions built with scapy from the same attack
behavior the honeypot logs — NOT live wire captures. The dev host has no
packet-capture driver (npcap/WinPcap), so we cannot sniff the real socket
traffic; instead we rebuild plausible TCP/HTTP/SSH-banner exchanges for the
lab topology (attacker .10 → honeypot .20) as illustrative evidence.

Run:  python attacks/make_pcaps.py     (writes data/pcaps/*.pcap)
See data/pcaps/README.md for the honesty disclosure.
"""
import os
import time

from scapy.all import Ether, IP, TCP, Raw, wrpcap

ATTACKER = "192.168.56.10"
HONEYPOT = "192.168.56.20"
# Fixed lab MACs so scapy never queries the host routing table (fast, offline).
MAC_A = "08:00:27:11:22:33"      # attacker VM (VirtualBox OUI)
MAC_H = "08:00:27:44:55:66"      # honeypot VM
HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "..", "data", "pcaps")

SSH_BANNER_S = b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6\r\n"
SSH_BANNER_C = b"SSH-2.0-OpenSSH_8.9\r\n"
FTP_BANNER = b"220 (vsFTPd 3.0.5)\r\n"


def build_stream(sport, dport, exchanges, t0):
    """One TCP connection: handshake + request/response pairs + teardown.
    exchanges = [(client_bytes, server_bytes), ...]."""
    pkts = []
    xc, xs = 1000, 5000
    t = [t0]

    def pkt(src, dst, flags, seq, ack, payload=b""):
        smac = MAC_A if src == ATTACKER else MAC_H
        dmac = MAC_A if dst == ATTACKER else MAC_H
        p = Ether(src=smac, dst=dmac) / IP(src=src, dst=dst) / TCP(
            sport=sport, dport=dport, flags=flags, seq=seq, ack=ack)
        if payload:
            p = p / Raw(load=payload)
        p.time = t[0]
        t[0] += 0.002
        pkts.append(p)

    pkt(ATTACKER, HONEYPOT, "S", xc, 0)
    pkt(HONEYPOT, ATTACKER, "SA", xs, xc + 1)
    pkt(ATTACKER, HONEYPOT, "A", xc + 1, xs + 1)
    xc += 1; xs += 1
    for cb, sb in exchanges:
        if cb:
            pkt(ATTACKER, HONEYPOT, "PA", xc, xs, cb)
            xc += len(cb)
        if sb:
            pkt(HONEYPOT, ATTACKER, "PA", xs, xc, sb)
            xs += len(sb)
    pkt(ATTACKER, HONEYPOT, "FA", xc, xs)
    pkt(HONEYPOT, ATTACKER, "FA", xs, xc + 1)
    pkt(ATTACKER, HONEYPOT, "A", xc + 1, xs + 1)
    return pkts


def http_req(method, path, ua="gobuster/3.6", body=None):
    h = f"{method} {path} HTTP/1.1\r\nHost: {HONEYPOT}\r\nUser-Agent: {ua}\r\n"
    if body:
        h += f"Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {len(body)}\r\n"
    h += "Connection: close\r\n\r\n"
    return (h + (body or "")).encode()


def http_resp(status, reason, body=b"", server="Apache/2.4.54 (Ubuntu)"):
    return (f"HTTP/1.1 {status} {reason}\r\nServer: {server}\r\n"
            f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n").encode() + body


def make_recon():
    pkts = []
    t0 = time.time() - 3600
    # SSH banner grab
    pkts += build_stream(40001, 22, [(SSH_BANNER_C, SSH_BANNER_S)], t0)
    # FTP banner grab
    pkts += build_stream(40002, 21, [(b"", FTP_BANNER), (b"QUIT\r\n", b"221 Goodbye.\r\n")], t0 + 1)
    # HTTP root + server-status probe
    pkts += build_stream(40003, 80, [(http_req("GET", "/", "Mozilla/5.0 (compatible; Nmap Scripting Engine)"),
                                      http_resp(200, "OK", b"<html>login</html>"))], t0 + 2)
    pkts += build_stream(40004, 80, [(http_req("GET", "/server-status", "Nmap"),
                                      http_resp(403, "Forbidden"))], t0 + 3)
    return pkts


def make_brute_http():
    pkts = []
    t0 = time.time() - 3000
    users = ["admin", "root", "administrator", "test"]
    passes = ["123456", "password", "admin", "letmein"]
    i = 0
    for u in users:
        for p in passes:
            body = f"username={u}&password={p}"
            pkts += build_stream(41000 + i, 80,
                                 [(http_req("POST", "/login", "Mozilla/5.0 BurpSuite", body),
                                   http_resp(200, "OK", b"<html>Invalid credentials</html>"))],
                                 t0 + i * 0.4)
            i += 1
    return pkts


def make_web_recon():
    pkts = []
    t0 = time.time() - 2400
    paths = ["/admin", "/wp-login.php", "/.env", "/phpmyadmin", "/.git/config",
             "/backup.zip", "/config.php", "/xmlrpc.php", "/administrator", "/server-status"]
    for i, path in enumerate(paths):
        status, reason = (403, "Forbidden") if path in ("/.env", "/.git/config") else (404, "Not Found")
        pkts += build_stream(42000 + i, 80,
                             [(http_req("GET", path, "gobuster/3.6"),
                               http_resp(status, reason))], t0 + i * 0.15)
    return pkts


def make_brute_ssh():
    """Many short SSH connections. Post-banner SSH auth is encrypted, so the
    payload bytes after the banner are opaque (represented as binary noise)."""
    pkts = []
    t0 = time.time() - 1800
    for i in range(12):
        opaque = bytes((i * 7 + j) % 256 for j in range(48))   # encrypted auth (opaque)
        pkts += build_stream(43000 + i, 22,
                             [(SSH_BANNER_C, SSH_BANNER_S), (opaque, opaque)],
                             t0 + i * 0.6)
    return pkts


def make_slowloris():
    """Many connections holding partial HTTP headers open (never completing)."""
    pkts = []
    t0 = time.time() - 1200
    for i in range(20):
        partial = b"GET / HTTP/1.1\r\nHost: " + HONEYPOT.encode() + b"\r\n"
        keepalive = [(partial, b""), (b"X-a: b\r\n", b""), (b"X-a: b\r\n", b"")]
        pkts += build_stream(44000 + i, 80, keepalive, t0 + i * 0.1)
    return pkts


def main():
    os.makedirs(OUT, exist_ok=True)
    sets = {
        "recon.pcap": make_recon(),
        "brute_force_http.pcap": make_brute_http(),
        "web_recon.pcap": make_web_recon(),
        "brute_force_ssh.pcap": make_brute_ssh(),
        "dos_slowloris.pcap": make_slowloris(),
    }
    for name, pkts in sets.items():
        path = os.path.join(OUT, name)
        wrpcap(path, pkts)
        print(f"wrote {name:24} {len(pkts):4} packets")
    print("reference pcaps ->", os.path.normpath(OUT))


if __name__ == "__main__":
    main()