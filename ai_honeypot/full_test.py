"""Full-stack smoke test — start all services + advanced engine, fire every
attack, verify sessions logged + verdicts recorded. Run from ai_honeypot/."""
import json, os, sys, time, threading, urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from honeypot.server import load_config, start_all
from honeypot.logger import tail
from response.engine import ResponseEngine
from attacks import simulator

cfg = load_config()
log_path = cfg["paths"]["logs"]
act_path = cfg["paths"]["actions"]
off_log = os.path.getsize(log_path) if os.path.exists(log_path) else 0
off_act = os.path.getsize(act_path) if os.path.exists(act_path) else 0

def count_new(path, off):
    if not os.path.exists(path):
        return []
    with open(path, encoding="utf-8") as f:
        f.seek(off)
        return [json.loads(l) for l in f if l.strip()]

print("=== starting all services + advanced engine ===")
stop, logger, _ = start_all(cfg)   # all three services
pred = None
try:
    from ml.predict import Predictor
    pred = Predictor(os.path.join(cfg["paths"]["artifacts"], "model.joblib"))
    print("[ok] predictor loaded")
except Exception as e:
    print(f"[warn] no predictor: {e}")
eng = ResponseEngine(cfg, predictor=pred, act_enabled=True)
eng.start_background()
time.sleep(1.5)

print("=== firing every attack ===")
for label in simulator.LIVE_ATTACKS:
    t0 = time.time()
    try:
        simulator.live_one(label, "127.0.0.1", cfg["ports"])
        print(f"  {label:18} ok ({time.time()-t0:.1f}s)")
    except Exception as e:
        print(f"  {label:18} FAIL: {e}")

print("=== waiting for engine + http flusher ===")
time.sleep(25)   # HTTP sessions flush after ~15s idle + 3s tick

new_sessions = count_new(log_path, off_log)
new_actions = count_new(act_path, off_act)
print(f"\nnew sessions logged : {len(new_sessions)}")
print(f"new verdicts scored : {len(new_actions)}")
from collections import Counter
print("verdicts:", dict(Counter(a.get("verdict") for a in new_actions)))
print("services hit:", dict(Counter(s.get("service") for s in new_sessions)))
for a in new_actions:
    print(f"   {a.get('verdict','?'):18} {a.get('confidence',0):.0%}  acts={a.get('actions')}")

# dashboard check
try:
    from dashboard.app import serve as dash_serve
    threading.Thread(target=dash_serve, args=(cfg,), daemon=True).start()
    time.sleep(1.5)
    r = urllib.request.urlopen(f"http://localhost:{cfg['ports']['dashboard']}/api/feed", timeout=5)
    data = json.loads(r.read())
    print(f"dashboard /api/feed: {len(data) if isinstance(data, list) else 'ok'}")
except Exception as e:
    print(f"dashboard FAIL: {e}")

stop.set(); eng.stop()
print("\n=== DONE ===")
