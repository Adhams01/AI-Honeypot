"""Live dashboard — dark SOC-style feed.

GET /            -> single-page UI (auto-refresh 2s)
GET /api/feed    -> {sessions:[{session...,verdict...}], stats}
Each new session is scored by ml.predict.Predictor when a trained model exists.
"""
from __future__ import annotations

import json
import os
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from flask import Flask, jsonify  # noqa: E402
import logging

from honeypot.logger import tail  # noqa: E402

# suppress Flask dev server warning
logging.getLogger("werkzeug").setLevel(logging.ERROR)

HTML = """<!doctype html><html><head><meta charset=utf-8><title>AI Honeypot — SOC</title>
<style>
body{background:#0b1220;color:#b0bcd4;font:14px Calibri,Arial;margin:0}
h1{color:#e88d2a;font-size:20px}h2{color:#e8edf5;font-size:14px;margin:0 0 8px}
.hd{padding:14px 22px;background:#0f1729;border-bottom:2px solid #26334f;display:flex;gap:24px;align-items:baseline}
.hd span{color:#66748f;font-size:12px}
.grid{display:grid;grid-template-columns:1fr 300px;gap:14px;padding:14px 22px}
.card{background:#131c2e;border:1px solid #26334f;border-radius:8px;padding:12px}
table{width:100%;border-collapse:collapse;font-size:12.5px}
td,th{padding:6px 8px;border-bottom:1px solid #1b2745;text-align:left;vertical-align:top}
th{color:#66748f;font-weight:600;text-transform:uppercase;font-size:10.5px}
.lbl{font-weight:700}.recon{color:#2ba5bf}.brute{color:#c25555}.web{color:#6a5ac8}
.mal{color:#e88d2a}.dos{color:#c25555;font-weight:700}.human{color:#3fa45b}
.benign{color:#66748f}.unscored{color:#444}
.shap{color:#66748f;font-size:11px}.att{color:#2ba5bf;font-size:11px}
.stat{font-size:22px;color:#e8edf5;font-weight:700}
.alert{background:#2a1518;border:1px solid #c25555;color:#e8a0a0;border-radius:6px;
padding:7px 9px;margin-bottom:6px;font-size:12px}
small{color:#66748f}
</style></head><body>
<div class=hd><h1>AI HONEYPOT</h1><span id=sub>live session feed · ML verdicts · ATT&CK</span>
<span style="margin-left:auto" id=clock></span></div>
<div class=grid><div class=card><h2>SESSIONS</h2>
<table><tr><th>time</th><th>src</th><th>svc</th><th>verdict</th><th>conf</th><th>att&ck</th><th>why</th></tr>
<tbody id=rows></tbody></table></div>
<div><div class=card><h2>STATS</h2><div id=stats></div></div>
<div class=card style="margin-top:14px"><h2>ALERTS</h2><div id=alerts><small>none</small></div></div></div></div>
<script>
const cls=l=>l?(l.startsWith('brute')?'brute':l.startsWith('dos')?'dos':
l.startsWith('mal')?'mal':l.startsWith('human')?'human':l==='benign'?'benign':
l==='recon'?'recon':l==='web_recon'?'web':'unscored'):'unscored';
async function tick(){
 const r=await fetch('/api/feed');const d=await r.json();
 document.getElementById('rows').innerHTML=d.sessions.map(s=>{
  const v=s.verdict||{};const rs=(v.shap_reasons||[]).map(x=>
    `<div class=shap>${x.feature}=${(+x.value).toFixed(1)}</div>`).join('');
  const att=(v.attck||[]).map(t=>`<div class=att>${t}</div>`).join('');
  const act=(s.actions||[]).length?`<div class=att>⚡${s.actions.join(',')}</div>`:'';
  return `<tr><td><small>${(s.end_ts||s.start_ts||'').slice(11,19)}</small></td>
  <td>${s.src_ip}</td><td>${s.service}</td>
  <td class="lbl ${cls(v.label)}">${v.label||'—'}</td>
  <td>${v.confidence?(v.confidence*100).toFixed(0)+'%':''}</td>
  <td>${att}</td><td>${rs}${act}</td></tr>`}).join('');
 document.getElementById('stats').innerHTML=
   `<div class=stat>${d.stats.total}</div><small>sessions</small><br>`+
   Object.entries(d.stats.by_label).map(([k,n])=>
    `<div><span class="${cls(k)}">${k}</span> · ${n}</div>`).join('')+
   `<br><small>${d.stats.alerts} alerts · model: ${d.stats.model}</small>`;
 document.getElementById('alerts').innerHTML=d.alerts.length?
   d.alerts.map(a=>`<div class=alert>${a.ts.slice(11,19)} <b>${a.src_ip}</b> → ${a.verdict}
   (${(a.confidence*100).toFixed(0)}%) [${a.actions.join(', ')}]</div>`).join(''):
   '<small>none</small>';
 document.getElementById('clock').textContent=new Date().toLocaleTimeString();
}
tick();setInterval(tick,2000);
</script></body></html>"""


def create_app(cfg: dict):
    app = Flask(__name__)
    log_path = cfg["paths"]["logs"]
    actions_path = cfg["paths"]["actions"]

    predictor = None
    try:
        from ml.predict import Predictor
        predictor = Predictor(os.path.join(cfg["paths"]["artifacts"], "model.joblib"))
        print("[dash]  model loaded — live scoring enabled")
    except Exception as e:
        print(f"[dash]  no model ({e}) — sessions shown unlabeled; run ml.train")

    @app.route("/")
    def index():
        return HTML

    verdict_cache = {}

    @app.route("/api/feed")
    def feed():
        sessions = tail(log_path, last_n=60)
        verdicts = {}
        for s in sessions:
            sid = s.get("session_id")
            if sid in verdict_cache:
                verdicts[sid] = verdict_cache[sid]
                continue
            if predictor is not None:
                try:
                    verdict_cache[sid] = predictor.predict(s)
                except Exception:
                    verdict_cache[sid] = {"label": "unscored"}
            else:
                verdict_cache[sid] = {"label": s.get("label") or "unscored"}
            verdicts[sid] = verdict_cache[sid]
        actions = tail(actions_path, last_n=200)
        by_sid = {}
        for a in actions:
            by_sid.setdefault(a.get("session_id"), []).extend(a.get("actions", []))
        for s in sessions:
            s["verdict"] = verdicts.get(s.get("session_id"), {})
            s["actions"] = by_sid.get(s.get("session_id"), [])
        labels = Counter((s["verdict"].get("label") or "unscored") for s in sessions)
        return jsonify({
            "sessions": list(reversed(sessions)),
            "stats": {"total": len(sessions), "by_label": dict(labels),
                      "alerts": len(actions),
                      "model": getattr(predictor, "name", "none")},
            "alerts": list(reversed(actions))[:12],
        })

    return app


def serve(cfg: dict):
    app = create_app(cfg)
    print(f"[dash]  http://localhost:{cfg['ports']['dashboard']}")
    app.run(host="127.0.0.1", port=cfg["ports"]["dashboard"],
            threaded=True, use_reloader=False)


if __name__ == "__main__":
    from honeypot.server import load_config
    serve(load_config())
