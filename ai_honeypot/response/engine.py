"""Response engine — tails the session log, asks the ML model for a verdict,
then applies an action. Closes the Lecture-1 prevent→detect→respond loop.

Verdict → action table (mirrors proposal slide 11):
  brute_force_*   → flag_tarpit(ip): future replies get exponentially slower
  dos_attempt     → block(ip) + generated firewall rule + IOC
  malware_delivery→ IOC with payload hash (payload already quarantined)
  recon/web_recon → watchlist IOC (correlates returning attackers)
  human_intruder  → high-priority alert IOC
  benign          → nothing
"""
from __future__ import annotations

import json
import os
import threading
import time
from collections import defaultdict

from . import policy
from .blocklist import append_blocklist, append_ioc

ACTED = {"brute_force_ssh", "brute_force_ftp", "brute_force_http",
         "dos_attempt", "malware_delivery", "recon", "web_recon",
         "human_intruder"}


class ResponseEngine:
    def __init__(self, cfg: dict, predictor=None, act_enabled: bool = True):
        self.cfg = cfg
        self.predictor = predictor            # ml.predict.Predictor or None
        self.act_enabled = act_enabled        # False = verdicts only, no actions
        self.log_path = cfg["paths"]["logs"]
        self.seen: set[str] = set()
        self.conn_times: dict[str, list[float]] = defaultdict(list)
        self.actions_path = cfg["paths"]["actions"]
        self._stop = threading.Event()

    # ---------------- verdict ----------------
    def verdict(self, session: dict) -> dict:
        if self.predictor is not None:
            try:
                return self.predictor.predict(session)
            except Exception as e:
                return {"label": "unscored", "confidence": 0.0, "error": str(e)[:80]}
        return {"label": "unscored", "confidence": 0.0}

    # ---------------- actions ----------------
    def act(self, session: dict, verdict: dict) -> dict:
        ip = session.get("src_ip", "")
        label = verdict.get("label", "")
        if label == "benign" or label == "unscored" or label == "":
            return {"actions": []}
        if not self.act_enabled:
            self._record(session, verdict, [])   # verdict visible, no actions
            return {"actions": []}
        actions = []

        if label in ("brute_force_ssh", "brute_force_ftp", "brute_force_http"):
            policy.flag_tarpit(ip)
            actions.append("tarpit+1")
        if label == "dos_attempt":
            policy.flag_tarpit(ip)          # rate-limit: stall this IP's replies
            policy.block(ip)
            append_blocklist(ip, self.cfg["paths"]["blocklist"],
                             self.cfg.get("response", {}).get("block_rule_format", "iptables"),
                             reason="dos_attempt")
            actions.append("rate-limit+block-rule")
        if label in ("malware_delivery", "human_intruder", "recon", "web_recon"):
            append_ioc(session, verdict, self.cfg["paths"]["iocs"])
            actions.append("ioc-export")
        if label in ("brute_force_ssh", "brute_force_ftp", "brute_force_http",
                     "dos_attempt"):
            append_ioc(session, verdict, self.cfg["paths"]["iocs"])
            actions.append("ioc-export")

        if actions:
            self._record(session, verdict, actions)
        return {"actions": actions}

    def _record(self, session: dict, verdict: dict, actions: list[str]):
        os.makedirs(os.path.dirname(self.actions_path), exist_ok=True)
        rec = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime()),
               "session_id": session.get("session_id"),
               "src_ip": session.get("src_ip"),
               "verdict": verdict.get("label"),
               "confidence": verdict.get("confidence"),
               "actions": actions}
        with open(self.actions_path, "a", encoding="utf-8") as f:
            f.write(json.dumps(rec) + "\n")
        print(f"[response] {session.get('src_ip')} -> {verdict.get('label')} "
              f"({verdict.get('confidence', 0):.0%}) :: {', '.join(actions)}")

    # ---------------- main loop ----------------
    def run(self, poll_s: float = 1.5):
        print("[response] engine armed — watching", self.log_path)
        pos = os.path.getsize(self.log_path) if os.path.exists(self.log_path) else 0
        while not self._stop.is_set():
            try:
                if os.path.exists(self.log_path):
                    with open(self.log_path, encoding="utf-8") as f:
                        f.seek(pos)
                        for line in f:
                            line = line.strip()
                            if not line:
                                continue
                            try:
                                s = json.loads(line)
                            except json.JSONDecodeError:
                                continue
                            sid = s.get("session_id")
                            if sid and sid not in self.seen:
                                self.seen.add(sid)
                                v = self.verdict(s)
                                self.act(s, v)
                        pos = f.tell()
            except FileNotFoundError:
                pass
            self._stop.wait(poll_s)

    def start_background(self) -> threading.Thread:
        t = threading.Thread(target=self.run, daemon=True, name="response-engine")
        t.start()
        return t

    def stop(self):
        self._stop.set()
