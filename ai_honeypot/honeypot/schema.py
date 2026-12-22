"""Session record schema + helpers.

One session = one JSON object appended to data/logs/sessions.jsonl.
The schema is the contract between the honeypot (Adham), the ML pipeline
(Member 3) and the dashboard/response engine (Member 4) — keep it stable.

Lecture 1 link: this log IS our audit trail / accountability mechanism.
"""
from __future__ import annotations

import time
import uuid
from dataclasses import dataclass, field, asdict
from typing import Any

SERVICES = ("ssh", "ftp", "http")
LABELS = (
    "recon", "brute_force_ssh", "brute_force_ftp", "brute_force_http",
    "web_recon", "malware_delivery", "dos_attempt", "human_intruder",
    "benign", "wild",
)


def now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime())


@dataclass
class Session:
    """A full attacker interaction from connect to disconnect."""
    src_ip: str
    src_port: int
    service: str
    session_id: str = field(default_factory=lambda: uuid.uuid4().hex[:12])
    dst_port: int = 0
    start_ts: str = field(default_factory=now_iso)
    end_ts: str = ""
    duration_s: float = 0.0
    credentials: list[dict] = field(default_factory=list)      # {user, pass, ts}
    commands: list[dict] = field(default_factory=list)          # {cmd, ts, flight_ms_mean, paste}
    http_requests: list[dict] = field(default_factory=list)     # {method, path, ua, ts, status}
    uploads: list[dict] = field(default_factory=list)           # {filename, sha256, size}
    keystroke: dict = field(default_factory=dict)               # flight/dwell stats, paste_ratio
    banner_grabbed: bool = False
    connections_count: int = 1          # >1 for flood-style bursts grouped per source
    label: str | None = None            # set by simulator / response engine later
    meta: dict = field(default_factory=dict)

    _t0: float = field(default=0.0, repr=False)

    def open(self):
        self._t0 = time.time()
        self.start_ts = now_iso()

    def close(self):
        self.end_ts = now_iso()
        self.duration_s = round(time.time() - self._t0, 3)

    def add_cred(self, user: str, pw: str):
        self.credentials.append({"user": user, "pass": pw, "ts": now_iso()})

    def add_command(self, cmd: str, flight_ms_mean: float = 0.0, paste: bool = False):
        self.commands.append({"cmd": cmd, "ts": now_iso(),
                              "flight_ms_mean": round(flight_ms_mean, 1), "paste": paste})

    def add_http(self, method: str, path: str, ua: str = "", status: int = 200):
        self.http_requests.append({"method": method, "path": path, "ua": ua,
                                   "ts": now_iso(), "status": status})

    def add_upload(self, filename: str, sha256: str, size: int):
        self.uploads.append({"filename": filename, "sha256": sha256, "size": size})

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d.pop("_t0", None)
        return d

    @staticmethod
    def validate(d: dict) -> list[str]:
        """Return list of schema problems (empty = valid)."""
        errs = []
        for k in ("session_id", "src_ip", "service", "start_ts"):
            if k not in d:
                errs.append(f"missing field: {k}")
        if d.get("service") not in SERVICES:
            errs.append(f"bad service: {d.get('service')}")
        if d.get("label") is not None and d["label"] not in LABELS:
            errs.append(f"bad label: {d['label']}")
        return errs
