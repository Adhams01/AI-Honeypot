"""Thread-safe JSONL session logger.

Append-only: every completed Session becomes one line in sessions.jsonl.
The dashboard and response engine tail this file; the ML pipeline batch-reads it.
"""
from __future__ import annotations

import json
import os
import threading
from pathlib import Path

_lock = threading.Lock()


class SessionLogger:
    def __init__(self, path: str):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def write(self, session) -> str:
        """Write a Session (dataclass or dict) as one JSONL record."""
        d = session.to_dict() if hasattr(session, "to_dict") else dict(session)
        errs = _validate(d)
        if errs:
            d.setdefault("meta", {})["schema_errors"] = errs
        line = json.dumps(d, separators=(",", ":"), ensure_ascii=False)
        with _lock:
            with open(self.path, "a", encoding="utf-8") as f:
                f.write(line + "\n")
        return d["session_id"]

    def read_all(self) -> list[dict]:
        if not self.path.exists():
            return []
        out = []
        with open(self.path, encoding="utf-8") as f:
            for ln in f:
                ln = ln.strip()
                if ln:
                    try:
                        out.append(json.loads(ln))
                    except json.JSONDecodeError:
                        continue
        return out


def _validate(d: dict) -> list[str]:
    from .schema import Session
    return Session.validate(d)


def tail(path: str, last_n: int = 50) -> list[dict]:
    """Read the last n sessions (for the dashboard / GUI live feed).

    Walks the file backwards in blocks, prepending each block to a buffer until
    it holds more than last_n newlines, so the newest records are always kept.
    """
    if not os.path.exists(path) or last_n <= 0:
        return []
    with open(path, "rb") as f:
        f.seek(0, os.SEEK_END)
        pos, block, data = f.tell(), 8192, b""
        while pos > 0 and data.count(b"\n") <= last_n:
            read = min(block, pos)
            pos -= read
            f.seek(pos)
            data = f.read(read) + data
    out = []
    lines = [ln for ln in data.split(b"\n") if ln.strip()]
    for ln in lines[-last_n:]:
        try:
            out.append(json.loads(ln))
        except json.JSONDecodeError:
            pass
    return out
