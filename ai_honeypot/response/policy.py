"""Shared policy state — honeypot services ask here before answering.

Updated in-process by the response engine (same process under run_demo),
with a JSON file fallback (data/tarpit.json) for cross-process setups.
"""
from __future__ import annotations

import json
import os
import threading
import time

_lock = threading.Lock()
_tarpit: dict[str, float] = {}        # ip -> delay_s multiplier count
_blocked: dict[str, float] = {}       # ip -> unix ts when blocked
_flags_file = "data/tarpit.json"


def is_local(ip: str) -> bool:
    return ip in ("127.0.0.1", "::1", "localhost") or ip.startswith("127.")


def tarpit_delay(ip: str, base: float, mult: float, cap: float,
                 exempt_local: bool = False) -> float:
    """Seconds a service should stall before answering this IP."""
    if exempt_local and is_local(ip):
        return 0.0
    with _lock:
        n = _tarpit.get(ip, 0.0)
    if not n and os.path.exists(_flags_file):
        try:
            n = json.load(open(_flags_file)).get("tarpit", {}).get(ip, 0.0)
        except Exception:
            n = 0.0
    return min(cap, base * (mult ** n)) if n else 0.0


def flag_tarpit(ip: str):
    with _lock:
        _tarpit[ip] = _tarpit.get(ip, 0.0) + 1.0
    _persist()


def is_blocked(ip: str) -> bool:
    with _lock:
        return ip in _blocked


def block(ip: str):
    with _lock:
        _blocked[ip] = time.time()
    _persist()


def _persist():
    try:
        os.makedirs("data", exist_ok=True)
        with _lock:
            payload = {"tarpit": dict(_tarpit), "blocked": dict(_blocked)}
        with open(_flags_file, "w") as f:
            json.dump(payload, f)
    except Exception:
        pass
