"""IOC + blocklist writer — the defensive artifact of the project.

Outputs:
  data/blocklist.txt   — one generated block rule per line (fail2ban-style)
  data/iocs.jsonl      — indicators per flagged session (IPs, creds, hashes)
"""
from __future__ import annotations

import json
import os
import threading

_lock = threading.Lock()


def block_rule(ip: str, fmt: str = "iptables") -> str:
    if fmt == "netsh":
        return (f'netsh advfirewall firewall add rule name="HoneypotBlock {ip}" '
                f'dir=in action=block remoteip={ip}')
    return f"iptables -A INPUT -s {ip} -j DROP   # honeypot:auto"


def append_blocklist(ip: str, path: str, fmt: str = "iptables", reason: str = ""):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    rule = block_rule(ip, fmt)
    with _lock:
        existing = set()
        if os.path.exists(path):
            with open(path, encoding="utf-8") as f:
                existing = set(f.read().splitlines())
        if not any(e.startswith(rule) for e in existing):
            line = rule + (f"  # {reason}" if reason else "")
            with open(path, "a", encoding="utf-8") as f:
                f.write(line + "\n")


def append_ioc(session: dict, verdict: dict, path: str):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    ioc = {
        "ts": session.get("end_ts") or session.get("start_ts"),
        "session_id": session.get("session_id"),
        "src_ip": session.get("src_ip"),
        "service": session.get("service"),
        "verdict": verdict.get("label"),
        "confidence": verdict.get("confidence"),
        "attck": verdict.get("attck"),
        "credentials": session.get("credentials", [])[:20],
        "payload_hashes": [u.get("sha256") for u in session.get("uploads", [])],
        "commands_sample": [c.get("cmd") for c in session.get("commands", [])][:15],
    }
    with _lock:
        with open(path, "a", encoding="utf-8") as f:
            f.write(json.dumps(ioc, ensure_ascii=False) + "\n")
