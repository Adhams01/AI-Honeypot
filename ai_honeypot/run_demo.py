"""One-command demo — the Member-4 "run_demo" deliverable.

  python run_demo.py prep      generate dataset + train the ML model
  python run_demo.py demo      start honeypot + response engine + dashboard,
                              then replay live attacks at localhost
  python run_demo.py up        services only (for manual/Kali attacks)
  python run_demo.py status    show counts of logs/IOCs/blocklist
"""
from __future__ import annotations

import os
import subprocess
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from honeypot.server import load_config, start_all          # noqa: E402
from response.engine import ResponseEngine                 # noqa: E402
from dashboard.app import serve as dash_serve              # noqa: E402


def _py(*args):
    return subprocess.call([sys.executable, *args],
                           cwd=os.path.dirname(os.path.abspath(__file__)))


def prep(n=2500, wild=800):
    # remove both files first so prep is idempotent (generate/wild append)
    for path in ("data/logs/sessions.jsonl", "data/wild/sessions.jsonl"):
        if os.path.exists(path):
            os.remove(path)
    print("=== generating labeled dataset ===")
    _py("-m", "attacks.simulator", "generate", "--n", str(n))
    print("=== generating wild set ===")
    _py("-m", "attacks.simulator", "wild", "--n", str(wild))
    print("=== training ML ===")
    return _py("-m", "ml.train")


def up(cfg, with_dash=True, with_engine=True):
    stop, logger, _threads = start_all(cfg)
    pred = None
    try:
        from ml.predict import Predictor
        pred = Predictor(os.path.join(cfg["paths"]["artifacts"], "model.joblib"))
        print("[demo]  predictor loaded")
    except Exception as e:
        print(f"[demo]  no trained model ({e}) — response engine will pass through")
    if with_engine:
        ResponseEngine(cfg, predictor=pred).start_background()
    if with_dash:
        threading.Thread(target=dash_serve, args=(cfg,), daemon=True).start()
    return stop


def demo(cfg):
    stop = up(cfg)
    time.sleep(1.5)
    print("\n=== replaying live attacks (simulator live mode) ===")
    _py("-m", "attacks.simulator", "live", "--host", "127.0.0.1",
        "--ssh", str(cfg["ports"]["ssh"]), "--ftp", str(cfg["ports"]["ftp"]),
        "--http", str(cfg["ports"]["http"]), "--rounds", "2")
    print(f"\n=== demo live — dashboard: http://localhost:{cfg['ports']['dashboard']}"
          " ===\nCtrl+C to stop. Try:  python attacks/http_brute.py --rounds 100\n"
          "or ssh -p 2222 admin@127.0.0.1  (any password ×3 gets a shell)")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        stop.set()
        print("\nstopped.")


def status(cfg):
    for name, path in [("sessions", cfg["paths"]["logs"]),
                       ("wild", cfg["paths"]["wild_logs"]),
                       ("IOCs", cfg["paths"]["iocs"]),
                       ("actions", cfg["paths"]["actions"]),
                       ("blocklist", cfg["paths"]["blocklist"])]:
        n = 0
        if os.path.exists(path):
            with open(path, encoding="utf-8") as f:
                n = sum(1 for ln in f if ln.strip())
        print(f"{name:10} {n:6}  {path}")


def main():
    cmd = sys.argv[1] if len(sys.argv) > 1 else "help"
    cfg = load_config()
    if cmd == "prep":
        sys.exit(prep())
    elif cmd == "up":
        up(cfg)
        print(f"[demo] services up — dashboard http://localhost:{cfg['ports']['dashboard']}")
        try:
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            pass
    elif cmd == "demo":
        demo(cfg)
    elif cmd == "status":
        status(cfg)
    else:
        print(__doc__)


if __name__ == "__main__":
    main()
