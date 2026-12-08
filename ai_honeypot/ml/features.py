"""Feature extractor — JSONL session logs → ML feature DataFrame.

~35 features across six categories (proposal slide 12):
timing / credentials / commands / behavioral (keystroke) / engagement / net+content.
"""
from __future__ import annotations

import math
import re

import numpy as np
import pandas as pd

COMMON_PASSES = {"123456", "password", "12345678", "qwerty", "123456789", "admin",
                 "letmein", "welcome", "root", "toor", "12345", "111111", "passw0rd"}
TOOL_HINTS = ("wget", "curl", "chmod", "crontab", "bash", "sh ", "python",
              "perl", "nc ", "nmap", "busybox", "/dev/tcp")
JUICE_PATHS = ("/admin", "/.env", "/wp-", "/phpmyadmin", "/.git", "/config",
               "/backup", "/server-status", "/xmlrpc")
TOOL_UAS = ("nmap", "gobuster", "dirb", "hydra", "nikto", "masscan", "sqlmap")


def _entropy(s: str) -> float:
    if not s:
        return 0.0
    from collections import Counter
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in Counter(s).values())


def _hour(iso: str) -> int:
    m = re.search(r"T(\d\d):", iso or "")
    return int(m.group(1)) if m else -1


def _base(cmd: str) -> str:
    """First token of a command, or '' for empty/whitespace-only input."""
    parts = cmd.split()
    return parts[0] if parts else ""


def extract(session: dict) -> dict:
    """One session dict → feature dict (label passthrough)."""
    creds = session.get("credentials", [])
    cmds = session.get("commands", [])
    reqs = session.get("http_requests", [])
    ks = session.get("keystroke", {})
    uploads = session.get("uploads", [])
    dur = session.get("duration_s", 0.0) or 0.001

    users = [c.get("user", "") for c in creds]
    pws = [c.get("pass", "") for c in creds]
    paths = [r.get("path", "") for r in reqs]
    uas = " ".join(r.get("ua", "") for r in reqs).lower()
    cmd_strs = [c.get("cmd", "") for c in cmds]
    cmd_blob = " ".join(cmd_strs).lower()

    f = {
        # ---- timing ----
        "duration_s": dur,
        "hour_of_day": _hour(session.get("start_ts", "")),
        "events_per_sec": (len(cmds) + len(reqs) + len(creds)) / dur,
        "n_connections": session.get("connections_count", 1),
        # ---- credentials ----
        "n_creds": len(creds),
        "unique_users": len(set(users)),
        "unique_passes": len(set(pws)),
        "pw_entropy_mean": float(np.mean([_entropy(p) for p in pws])) if pws else 0.0,
        "pw_common_ratio": (sum(1 for p in pws if p in COMMON_PASSES) / len(pws)) if pws else 0.0,
        "user_eq_pass": float(any(u == p and u for u, p in zip(users, pws))),
        "sql_inject_hint": float(any("'" in u or "or " in u.lower() for u in users)),
        # ---- commands ----
        "n_commands": len(cmds),
        "unique_commands": len(set(cmd_strs)),
        "cmd_diversity": (len(set(cmd_strs)) / len(cmds)) if cmds else 0.0,
        "n_recon_cmds": sum(1 for c in cmd_strs if _base(c) in
                            ("whoami", "id", "uname", "hostname", "w", "who", "last",
                             "ifconfig", "ip", "netstat", "ps", "df", "free", "env")),
        "n_fs_cmds": sum(1 for c in cmd_strs if _base(c) in
                         ("ls", "cd", "cat", "pwd", "find", "mkdir", "touch", "rm")),
        "n_download_cmds": sum(blob.count(t) for blob in cmd_strs for t in ("wget", "curl")),
        "n_persist_cmds": sum(1 for c in cmd_strs if _base(c) in
                              ("crontab", "systemctl", "chmod", "chattr")),
        "tool_hint_hits": sum(cmd_blob.count(t) for t in TOOL_HINTS),
        # ---- behavioral / keystroke ----
        "ks_n_events": ks.get("n_events", 0),
        "ks_flight_mean": ks.get("flight_ms_mean", 0.0),
        "ks_flight_std": ks.get("flight_ms_std", 0.0),
        "ks_paste_ratio": ks.get("paste_ratio", 0.0),
        # ---- engagement ----
        "n_uploads": len(uploads),
        "banner_grabbed": float(session.get("banner_grabbed", False)),
        # ---- network / content ----
        "n_http_reqs": len(reqs),
        "unique_paths": len(set(paths)),
        "path_diversity": (len(set(paths)) / len(paths)) if paths else 0.0,
        "juicy_path_hits": sum(sum(p.lower().count(j) for j in JUICE_PATHS) for p in paths),
        "tool_ua_hit": float(any(t in uas for t in TOOL_UAS)),
        "pct_404": (sum(1 for r in reqs if r.get("status") == 404) / len(reqs)) if reqs else 0.0,
        "svc_ssh": float(session.get("service") == "ssh"),
        "svc_ftp": float(session.get("service") == "ftp"),
        "svc_http": float(session.get("service") == "http"),
        "src_port": session.get("src_port", 0),
    }
    if session.get("label"):
        f["label"] = session["label"]
    return f


FEATURE_COLS = [k for k in extract({}) if k != "label"]


def load_jsonl(path: str) -> pd.DataFrame:
    import json
    rows = []
    with open(path, encoding="utf-8") as fh:
        for ln in fh:
            ln = ln.strip()
            if ln:
                try:
                    rows.append(extract(json.loads(ln)))
                except json.JSONDecodeError:
                    continue
    return pd.DataFrame(rows)


def sessions_from_jsonl(path: str) -> list[dict]:
    import json
    out = []
    with open(path, encoding="utf-8") as fh:
        for ln in fh:
            ln = ln.strip()
            if ln:
                try:
                    out.append(json.loads(ln))
                except json.JSONDecodeError:
                    pass
    return out
