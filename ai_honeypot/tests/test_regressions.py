"""Regression tests for bugs found during the final review.

Each test pins a specific fix so it cannot silently regress:
  * logger.tail keeps the NEWEST n records across block boundaries
  * features._base / extract survive empty + whitespace-only commands
  * blocklist dedups repeated IPs (one rule per IP)
  * tar-pit delay grows exponentially and respects the cap
  * Predictor emits non-empty SHAP reasons
  * response engine: dos -> rate-limit + block rule + IOC
  * HTTP catch-all: 403 for juicy paths, 404 otherwise; POST /login captures creds

Run: python -m pytest tests/ -q
"""
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from honeypot.logger import SessionLogger, tail            # noqa: E402
from honeypot.schema import Session                        # noqa: E402
from ml.features import extract, FEATURE_COLS, _base       # noqa: E402
from response import policy                                # noqa: E402
from response.blocklist import append_blocklist, block_rule  # noqa: E402
from response.engine import ResponseEngine                 # noqa: E402


# ---------------- logger.tail ----------------
def test_tail_keeps_newest_across_blocks(tmp_path):
    p = str(tmp_path / "s.jsonl")
    lg = SessionLogger(p)
    for i in range(300):                       # > one 8192-byte block
        s = Session(src_ip="1.2.3.4", src_port=1000 + i, service="ssh",
                    session_id=f"id{i:04d}")
        s.open(); s.add_command("whoami"); s.close()
        lg.write(s)
    got = tail(p, last_n=5)
    assert [g["session_id"] for g in got] == [f"id{i:04d}" for i in range(295, 300)]


def test_tail_missing_and_zero(tmp_path):
    assert tail(str(tmp_path / "nope.jsonl"), 10) == []
    p = str(tmp_path / "s.jsonl")
    SessionLogger(p).write(Session(src_ip="1.1.1.1", src_port=1, service="ssh"))
    assert tail(p, 0) == []


# ---------------- features empty-cmd guard ----------------
def test_base_empty_and_whitespace():
    assert _base("") == ""
    assert _base("   ") == ""
    assert _base("  ls -la ") == "ls"


def test_extract_empty_session():
    f = extract({})
    assert set(FEATURE_COLS) <= set(f)
    assert f["n_commands"] == 0 and f["n_creds"] == 0


def test_extract_empty_cmd_no_crash():
    s = {"service": "ssh", "commands": [{"cmd": ""}, {"cmd": "   "}, {"cmd": "ls"}]}
    f = extract(s)                             # must not raise on empty tokens
    assert f["n_commands"] == 3
    assert f["n_fs_cmds"] == 1                 # only the real 'ls' counts


# ---------------- blocklist dedup ----------------
def test_blocklist_dedup(tmp_path):
    p = str(tmp_path / "blocklist.txt")
    append_blocklist("9.9.9.9", p, reason="dos_attempt")
    append_blocklist("9.9.9.9", p, reason="dos_attempt")   # repeat -> ignored
    append_blocklist("8.8.8.8", p, reason="dos_attempt")
    lines = open(p, encoding="utf-8").read().splitlines()
    assert len(lines) == 2
    assert sum("9.9.9.9" in ln for ln in lines) == 1


def test_block_rule_formats():
    assert "iptables -A INPUT -s 1.2.3.4 -j DROP" in block_rule("1.2.3.4", "iptables")
    assert "netsh advfirewall" in block_rule("1.2.3.4", "netsh")


# ---------------- tar-pit policy ----------------
def test_tarpit_exponential_and_cap(tmp_path, monkeypatch):
    monkeypatch.setattr(policy, "_flags_file", str(tmp_path / "tarpit.json"))
    policy._tarpit.clear(); policy._blocked.clear()
    ip = "5.5.5.5"
    assert policy.tarpit_delay(ip, 0.4, 1.8, 8.0) == 0.0
    policy.flag_tarpit(ip)
    assert abs(policy.tarpit_delay(ip, 0.4, 1.8, 8.0) - 0.72) < 1e-6   # 0.4*1.8^1
    for _ in range(12):
        policy.flag_tarpit(ip)
    assert policy.tarpit_delay(ip, 0.4, 1.8, 8.0) == 8.0               # capped


def test_block_state(tmp_path, monkeypatch):
    monkeypatch.setattr(policy, "_flags_file", str(tmp_path / "tarpit.json"))
    policy._tarpit.clear(); policy._blocked.clear()
    assert not policy.is_blocked("7.7.7.7")
    policy.block("7.7.7.7")
    assert policy.is_blocked("7.7.7.7")


# ---------------- response engine actions ----------------
def _engine_cfg(tmp_path):
    return {"paths": {"logs": str(tmp_path / "sessions.jsonl"),
                      "actions": str(tmp_path / "actions.jsonl"),
                      "blocklist": str(tmp_path / "blocklist.txt"),
                      "iocs": str(tmp_path / "iocs.jsonl")},
            "response": {"block_rule_format": "iptables"}}


def test_response_dos_blocks_and_exports(tmp_path, monkeypatch):
    monkeypatch.setattr(policy, "_flags_file", str(tmp_path / "tarpit.json"))
    policy._tarpit.clear(); policy._blocked.clear()
    cfg = _engine_cfg(tmp_path)
    eng = ResponseEngine(cfg, predictor=None)
    s = {"session_id": "abc", "src_ip": "9.9.9.9", "service": "http"}
    res = eng.act(s, {"label": "dos_attempt", "confidence": 0.9})
    assert "rate-limit+block-rule" in res["actions"]
    assert policy.is_blocked("9.9.9.9")
    assert "9.9.9.9" in open(cfg["paths"]["blocklist"], encoding="utf-8").read()
    assert os.path.exists(cfg["paths"]["iocs"])
    assert os.path.exists(cfg["paths"]["actions"])


def test_response_brute_tarpits(tmp_path, monkeypatch):
    monkeypatch.setattr(policy, "_flags_file", str(tmp_path / "tarpit.json"))
    policy._tarpit.clear(); policy._blocked.clear()
    cfg = _engine_cfg(tmp_path)
    eng = ResponseEngine(cfg, predictor=None)
    s = {"session_id": "def", "src_ip": "6.6.6.6", "service": "ssh"}
    res = eng.act(s, {"label": "brute_force_ssh", "confidence": 0.8})
    assert "tarpit+1" in res["actions"]
    assert not policy.is_blocked("6.6.6.6")          # brute force stalls, not blocks


# ---------------- predictor SHAP reasons ----------------
@pytest.mark.skipif(not os.path.exists(os.path.join(ROOT, "artifacts", "model.joblib")),
                    reason="model bundle not trained yet")
def test_predictor_shap_reasons():
    from ml.predict import Predictor
    p = Predictor(os.path.join(ROOT, "artifacts", "model.joblib"))
    s = {"service": "ssh", "duration_s": 12.0,
         "credentials": [{"user": "root", "pass": "123456"}] * 30}
    v = p.predict(s)
    assert v["label"] in ("brute_force_ssh", "brute_force_ftp", "brute_force_http",
                          "dos_attempt", "human_intruder", "malware_delivery",
                          "recon", "web_recon", "benign")
    assert isinstance(v["shap_reasons"], list) and len(v["shap_reasons"]) > 0
    assert all({"feature", "value", "shap"} <= set(r) for r in v["shap_reasons"])


# ---------------- HTTP catch-all status + cred capture ----------------
def test_http_status_and_login_capture(tmp_path, monkeypatch):
    from honeypot.http_server import make_app, SessionTracker
    monkeypatch.setattr(policy, "tarpit_delay", lambda *a, **k: 0.0)   # no stall in tests
    cfg = {"host": "127.0.0.1", "ports": {"http": 8080}, "tarpit": {}}
    lg = SessionLogger(str(tmp_path / "s.jsonl"))
    tr = SessionTracker(cfg, lg)
    c = make_app(cfg, lg, tr).test_client()
    assert c.get("/admin").status_code == 403
    assert c.get("/.env").status_code == 403
    assert c.get("/no-such-path-xyz").status_code == 404
    assert c.post("/login", data={"username": "admin", "password": "123456"}).status_code == 200
    tr.flush_all()
    sessions = lg.read_all()
    assert any(cr["user"] == "admin" and cr["pass"] == "123456"
               for s in sessions for cr in s.get("credentials", []))