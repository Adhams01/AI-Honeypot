"""Fake HTTP service — CMS-style login + dir-busting capture.

Per-IP session aggregation: requests from one IP within a gap window belong
to the same session; a flusher thread writes finished sessions to the log.
Slowloris shows up as many long-lived per-IP sessions → dos_attempt features.
"""
from __future__ import annotations

import threading
import time
from collections import defaultdict

from flask import Flask, request, Response

from .schema import Session
from response import policy

GAP_S = 15          # idle gap that closes an HTTP "session"
FLUSH_EVERY_S = 3   # flusher tick — sessions land in the log within ~18s

LOGIN_PAGE = """<!doctype html><html><head><title>SiteAdmin — Login</title>
<style>body{{font-family:Arial;background:#f0f2f5;display:flex;justify-content:center;
align-items:center;height:100vh;margin:0}}.box{{background:#fff;padding:34px;width:320px;
border-radius:8px;box-shadow:0 2px 10px #0002}}h2{{margin:0 0 18px;color:#1a73e8}}
input{{width:100%;padding:10px;margin:6px 0;border:1px solid #ccd;border-radius:4px;
box-sizing:border-box}}button{{width:100%;padding:10px;background:#1a73e8;color:#fff;
border:0;border-radius:4px;cursor:pointer}}.err{{color:#c00;font-size:13px}}</style></head>
<body><div class="box"><h2>SiteAdmin</h2>{err}
<form method="post" action="/login">
<input name="username" placeholder="Username" autocomplete="off">
<input name="password" type="password" placeholder="Password">
<button>Sign in</button></form>
<p style="color:#889;font-size:12px">SiteAdmin CMS v4.2.1</p></div></body></html>"""


class SessionTracker:
    """Aggregates HTTP requests into per-IP Session objects."""

    def __init__(self, cfg, logger):
        self.cfg = cfg
        self.logger = logger
        self._sessions: dict[str, Session] = {}
        self._last: dict[str, float] = {}
        self._class: dict[str, str] = {}        # ip -> "login" | "scan"
        self._lock = threading.Lock()

    def record(self, ip: str, src_port: int, method: str, path: str,
               ua: str, status: int, creds: dict | None = None):
        # credential submissions are a distinct activity from scanning —
        # split sessions on class change so brute force isn't diluted by
        # the dir-bust that preceded it (and vice versa)
        cls = "login" if creds is not None else "scan"
        with self._lock:
            s = self._sessions.get(ip)
            if (s is not None and self._class.get(ip) not in (None, cls)
                    and s.http_requests):
                self._flush_locked(ip)
                s = None
            if s is None or time.time() - self._last.get(ip, 0) > GAP_S:
                if s is not None:
                    self._flush_locked(ip)
                s = Session(src_ip=ip, src_port=src_port, service="http",
                            dst_port=self.cfg["ports"]["http"])
                s.open()
                self._sessions[ip] = s
            self._last[ip] = time.time()
            self._class[ip] = cls
            s.add_http(method, path, ua, status)
            if creds:
                s.add_cred(creds.get("username", ""), creds.get("password", ""))

    def flush_idle(self):
        with self._lock:
            for ip in [ip for ip, t in self._last.items()
                       if time.time() - t > GAP_S]:
                self._flush_locked(ip)

    def flush_all(self):
        with self._lock:
            for ip in list(self._sessions):
                self._flush_locked(ip)

    def _flush_locked(self, ip):
        s = self._sessions.pop(ip, None)
        self._last.pop(ip, None)
        self._class.pop(ip, None)
        if s:
            s.close()
            self.logger.write(s)


def make_app(cfg: dict, logger, tracker: SessionTracker) -> Flask:
    app = Flask("honeypot_http")
    app.config["JSONIFY_AS_ASCII"] = False

    import logging
    logging.getLogger("werkzeug").setLevel(logging.ERROR)

    @app.after_request
    def _tarpit(resp):
        d = policy.tarpit_delay(request.remote_addr or "",
                                cfg.get("tarpit", {}).get("base_delay_s", 0.4),
                                cfg.get("tarpit", {}).get("multiplier_per_flag", 1.8),
                                cfg.get("tarpit", {}).get("max_delay_s", 8.0),
                                cfg.get("tarpit", {}).get("exempt_local", False))
        if d:
            time.sleep(d)
        return resp

    @app.route("/", methods=["GET"])
    def index():
        tracker.record(request.remote_addr or "?", request.environ.get("REMOTE_PORT", 0),
                       "GET", "/", request.headers.get("User-Agent", ""), 200)
        return LOGIN_PAGE.format(err="")

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "POST":
            creds = {"username": request.form.get("username", ""),
                     "password": request.form.get("password", "")}
            tracker.record(request.remote_addr or "?", request.environ.get("REMOTE_PORT", 0),
                           "POST", "/login", request.headers.get("User-Agent", ""), 200,
                           creds=creds)
            return LOGIN_PAGE.format(err='<p class="err">Invalid credentials. '
                                         'Attempt logged.</p>')
        tracker.record(request.remote_addr or "?", request.environ.get("REMOTE_PORT", 0),
                       "GET", "/login", request.headers.get("User-Agent", ""), 200)
        return LOGIN_PAGE.format(err="")

    @app.route("/<path:p>", methods=["GET", "POST", "PUT", "DELETE", "HEAD"])
    def catch_all(p: str):
        path = "/" + p
        # occasionally pretend a juicy path exists — keeps dir-busters digging
        juicy = path.lower() in ("/admin", "/wp-admin", "/.env", "/phpmyadmin",
                                 "/backup.zip", "/config.php")
        status = 403 if juicy else 404
        tracker.record(request.remote_addr or "?", request.environ.get("REMOTE_PORT", 0),
                       request.method, path, request.headers.get("User-Agent", ""), status)
        if juicy:
            return Response("Forbidden\n", status=403,
                            content_type="text/plain")
        return Response("<html><body><h1>404 Not Found</h1>"
                        "<hr>Apache/2.4.54 (Ubuntu)</body></html>",
                        status=404, content_type="text/html")

    return app


def _flusher(tracker: SessionTracker, stop: threading.Event):
    while not stop.is_set():
        tracker.flush_idle()
        stop.wait(FLUSH_EVERY_S)
    tracker.flush_all()          # don't lose pending sessions on shutdown


def serve(cfg: dict, logger, stop: threading.Event):
    tracker = SessionTracker(cfg, logger)
    app = make_app(cfg, logger, tracker)
    t = threading.Thread(target=_flusher, args=(tracker, stop), daemon=True)
    t.start()
    print(f"[http]  listening on :{cfg['ports']['http']}  (login page + catch-all 404)")
    try:
        app.run(host=cfg["host"], port=cfg["ports"]["http"],
                threaded=True, use_reloader=False)
    finally:
        tracker.flush_all()
