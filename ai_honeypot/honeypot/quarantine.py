"""Payload quarantine — save, hash, and statically profile dropped files.

Lab 4 link: mirrors the msfvenom→Wireshark→VirusTotal workflow, automated.
"""
from __future__ import annotations

import hashlib
import os
import re
import time
from pathlib import Path


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def extract_strings(data: bytes, min_len: int = 5, limit: int = 200) -> list[str]:
    """Pull printable ASCII runs — cheap static analysis."""
    out = re.findall(rb"[\x20-\x7e]{%d,}" % min_len, data)
    return [s.decode("ascii", "replace") for s in out[:limit]]


def quarantine(data: bytes, filename: str, qdir: str, src_ip: str = "",
               original_cmd: str = "") -> dict:
    """Store payload, return analysis artifact."""
    Path(qdir).mkdir(parents=True, exist_ok=True)
    sha = sha256_bytes(data)
    safe = "".join(c if c.isalnum() or c in "._-" else "_" for c in filename)[:60] or "payload.bin"
    stored = f"{int(time.time())}_{sha[:10]}_{safe}"
    fpath = os.path.join(qdir, stored)
    with open(fpath, "wb") as f:
        f.write(data)
    art = {
        "filename": filename,
        "stored_as": stored,
        "sha256": sha,
        "size": len(data),
        "src_ip": src_ip,
        "original_cmd": original_cmd,
        "strings_preview": extract_strings(data)[:20],
        "virustotal": virustotal_lookup(sha),
        "ts": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime()),
    }
    return art


def virustotal_lookup(sha256: str) -> dict:
    """Optional VT check — needs VT_API_KEY env var; else skipped (same as Lab 4)."""
    key = os.environ.get("VT_API_KEY")
    if not key:
        return {"status": "skipped", "reason": "VT_API_KEY not set"}
    try:
        import urllib.request, json
        req = urllib.request.Request(
            f"https://www.virustotal.com/api/v3/files/{sha256}",
            headers={"x-apikey": key})
        with urllib.request.urlopen(req, timeout=10) as r:
            j = json.loads(r.read())
            stats = j["data"]["attributes"]["last_analysis_stats"]
            return {"status": "ok", "malicious": stats.get("malicious", 0),
                    "total": sum(stats.values())}
    except Exception as e:
        return {"status": "error", "reason": str(e)[:120]}
