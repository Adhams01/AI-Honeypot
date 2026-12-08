"""AI Honeypot Console — desktop launcher (customtkinter, dark theme).

Pick which honeypot service(s) to run instead of all three, start/stop the
stack, fire canned attacks, and watch sessions arrive live.

  python gui.py        (or double-click "AI Honeypot Console" shortcut)
"""
from __future__ import annotations

import json
import os
import sys
import threading
import time
import webbrowser

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import customtkinter as ctk                          # noqa: E402

from honeypot.server import load_config, start_all   # noqa: E402
from honeypot.logger import tail                     # noqa: E402
from honeypot.llm_shell import check_ollama          # noqa: E402
from response.engine import ResponseEngine           # noqa: E402
from attacks import simulator                        # noqa: E402

BG      = "#0d1117"   # deep navy-black
PANEL   = "#161b26"
BORDER  = "#2a3140"
ACCENT  = "#5eead4"   # teal — matches the icon
WARN    = "#f87171"
DIM     = "#8b95a7"

SERVICES = [
    ("ssh",  "SSH Honeypot",  "Fake OpenSSH shell — credentials, keystroke timing, LLM responses"),
    ("ftp",  "FTP Honeypot",  "Fake vsftpd — USER/PASS brute force, upload quarantine"),
    ("http", "HTTP Honeypot", "Fake CMS login — credential capture, dir-busting catch-all"),
]

ATTACKS = [
    ("recon",            "Recon probe"),
    ("web_recon",        "Dir-bust scan"),
    ("brute_force_http", "HTTP brute force"),
    ("dos_attempt",      "Slowloris DoS"),
]


class App(ctk.CTk):
    def __init__(self):
        super().__init__()
        self.title("AI Honeypot Console")
        self.geometry("1060x640")
        self.minsize(940, 560)
        ctk.set_appearance_mode("dark")
        self.configure(fg_color=BG)

        self.cfg = load_config()
        self.stop_event = None
        self.engine = None
        self.running = False
        self._seen_ids = set()
        self._seeded = False
        self._last_actions = {}

        self._build()
        self._poll()
        self.protocol("WM_DELETE_WINDOW", self._quit)

    # ---------------- layout ----------------
    def _build(self):
        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(0, weight=1)

        side = ctk.CTkFrame(self, width=300, corner_radius=0, fg_color=PANEL,
                            border_width=0)
        side.grid(row=0, column=0, sticky="nsew")
        side.grid_propagate(False)

        ctk.CTkLabel(side, text="◉", font=("Segoe UI", 44),
                     text_color=ACCENT).pack(pady=(26, 0))
        ctk.CTkLabel(side, text="AI HONEYPOT", font=("Segoe UI", 19, "bold"),
                     text_color="white").pack()
        ctk.CTkLabel(side, text="deception · ML · response",
                     font=("Segoe UI", 11), text_color=DIM).pack(pady=(0, 18))

        ctk.CTkLabel(side, text="SERVICES — pick what to run",
                     font=("Segoe UI", 10, "bold"),
                     text_color=DIM).pack(anchor="w", padx=20)
        self.svc_vars = {}
        for key, name, desc in SERVICES:
            self._service_card(side, key, name, desc)

        ctk.CTkLabel(side, text="PIPELINE",
                     font=("Segoe UI", 10, "bold"),
                     text_color=DIM).pack(anchor="w", padx=20, pady=(14, 0))
        self.eng_var = ctk.BooleanVar(value=True)
        self.dash_var = ctk.BooleanVar(value=True)
        for var, name in ((self.eng_var, "Response engine (tar-pit / IOC)"),
                          (self.dash_var, "Web dashboard :5000")):
            ctk.CTkSwitch(side, text=name, variable=var,
                          font=("Segoe UI", 12), text_color="white",
                          progress_color=ACCENT).pack(anchor="w", padx=20, pady=6)

        self.start_btn = ctk.CTkButton(
            side, text="▶  START", height=46,
            font=("Segoe UI", 14, "bold"), fg_color=ACCENT,
            text_color="#0b1220", hover_color="#7ff5e0",
            command=self._toggle)
        self.start_btn.pack(fill="x", padx=20, pady=(22, 8))

        self.llm_lbl = ctk.CTkLabel(side, text="", font=("Segoe UI", 10),
                                    text_color=DIM, wraplength=250,
                                    justify="left")
        self.llm_lbl.pack(padx=20, anchor="w")

        # main area
        main = ctk.CTkFrame(self, fg_color=BG)
        main.grid(row=0, column=1, sticky="nsew")
        main.grid_columnconfigure(0, weight=1)
        main.grid_rowconfigure(1, weight=1)

        top = ctk.CTkFrame(main, fg_color=PANEL, corner_radius=10,
                           border_color=BORDER, border_width=1)
        top.grid(row=0, column=0, sticky="ew", padx=14, pady=(14, 8))
        self.status_lbl = ctk.CTkLabel(top, text="● stopped",
                                     font=("Segoe UI", 13, "bold"),
                                     text_color=DIM)
        self.status_lbl.pack(side="left", padx=14, pady=10)
        self.stat_lbl = ctk.CTkLabel(top, text="sessions: 0",
                                     font=("Segoe UI", 12), text_color=DIM)
        self.stat_lbl.pack(side="right", padx=14)
        ctk.CTkButton(top, text="Open dashboard", width=130, height=30,
                      fg_color=BORDER, hover_color="#3a4254",
                      command=lambda: webbrowser.open(
                          f"http://localhost:{self.cfg['ports']['dashboard']}"))\
            .pack(side="right", padx=4)

        atk = ctk.CTkFrame(main, fg_color=BG)
        atk.grid(row=1, column=0, sticky="new", padx=14)
        ctk.CTkLabel(atk, text="ATTACK", font=("Segoe UI", 10, "bold"),
                     text_color=DIM).pack(side="left", padx=(2, 10))
        self.atk_btns = []
        for label, name in ATTACKS:
            b = ctk.CTkButton(atk, text=name, width=120, height=30,
                              fg_color=PANEL, border_color=BORDER,
                              border_width=1, hover_color=BORDER,
                              text_color=ACCENT, state="disabled",
                              command=lambda l=label: self._attack(l))
            b.pack(side="left", padx=4, pady=4)
            self.atk_btns.append(b)
        wave = ctk.CTkButton(atk, text="⚡ Full wave", width=110, height=30,
                             fg_color="#3a2d13", border_color="#7a5b1e",
                             border_width=1, text_color="#fbbf24",
                             hover_color="#4a3a1e", state="disabled",
                             command=lambda: self._attack("wave"))
        wave.pack(side="left", padx=4)
        self.atk_btns.append(wave)

        self.feed = ctk.CTkTextbox(main, font=("Consolas", 11),
                                   fg_color=PANEL, border_color=BORDER,
                                   border_width=1, text_color="#c9d1d9",
                                   corner_radius=10, wrap="none")
        self.feed.grid(row=2, column=0, sticky="nsew", padx=14, pady=(8, 14))
        self.feed.insert("end", "  AI Honeypot Console — select services, press START.\n"
                               "  Sessions will appear here as attackers connect.\n")
        self.feed.configure(state="disabled")

        ok, msg = check_ollama(self.cfg.get("llm", {}))
        self.llm_lbl.configure(text=("LLM: " + msg)[:120])

    def _service_card(self, parent, key, name, desc):
        var = ctk.BooleanVar(value=(key == "ssh"))
        self.svc_vars[key] = var
        card = ctk.CTkFrame(parent, fg_color=BG, border_color=BORDER,
                            border_width=1, corner_radius=10)
        card.pack(fill="x", padx=16, pady=6)
        port = self.cfg["ports"][key]
        ctk.CTkSwitch(card, text=f"{name}  :{port}", variable=var,
                      font=("Segoe UI", 13, "bold"), text_color="white",
                      progress_color=ACCENT).pack(anchor="w", padx=12, pady=(10, 0))
        ctk.CTkLabel(card, text=desc, font=("Segoe UI", 10),
                     text_color=DIM, wraplength=230,
                     justify="left").pack(anchor="w", padx=12, pady=(0, 10))

    # ---------------- control ----------------
    def _toggle(self):
        if self.running:
            self._stop()
        else:
            self._start()

    def _start(self):
        services = tuple(k for k, v in self.svc_vars.items() if v.get())
        if not services:
            self._log("! pick at least one service")
            return
        self.stop_event, self.logger, _ = start_all(self.cfg, services=services)
        if self.eng_var.get():
            pred = None
            try:
                from ml.predict import Predictor
                pred = Predictor(os.path.join(
                    self.cfg["paths"]["artifacts"], "model.joblib"))
            except Exception:
                pass
            self.engine = ResponseEngine(self.cfg, predictor=pred)
            self.engine.start_background()
        if self.dash_var.get():
            from dashboard.app import serve as dash_serve
            threading.Thread(target=dash_serve, args=(self.cfg,),
                             daemon=True).start()
        self.running = True
        self.start_btn.configure(text="■  STOP", fg_color=WARN,
                                 hover_color="#fca5a5")
        self.status_lbl.configure(text="● live — " + " · ".join(services),
                                  text_color=ACCENT)
        for b in self.atk_btns:
            b.configure(state="normal")
        self._log(f"* stack up: {', '.join(services)}"
                  + (" + dashboard :5000" if self.dash_var.get() else ""))

    def _stop(self):
        if self.engine:
            self.engine.stop()
        if self.stop_event:
            self.stop_event.set()
        self.running = False
        self.start_btn.configure(text="▶  START", fg_color=ACCENT,
                                 hover_color="#7ff5e0")
        self.status_lbl.configure(text="● stopped", text_color=DIM)
        for b in self.atk_btns:
            b.configure(state="disabled")
        self._log("* stack stopped (dashboard thread exits with app)")

    def _attack(self, label):
        host = "127.0.0.1"
        ports = self.cfg["ports"]
        def run():
            try:
                if label == "wave":
                    simulator.live(host, ports, rounds=1)
                else:
                    simulator.live_one(label, host, ports)
            except Exception as e:
                self.after(0, self._log, f"! attack '{label}' failed: {e}")
        threading.Thread(target=run, daemon=True).start()
        self._log(f"> launched {label} → 127.0.0.1")

    # ---------------- live feed ----------------
    def _poll(self):
        try:
            sessions = tail(self.cfg["paths"]["logs"], 200)
            if not self._seeded:
                self._seen_ids = {s.get("session_id") for s in sessions}
                self._seeded = True
            else:
                for s in sessions:
                    sid = s.get("session_id")
                    if sid and sid not in self._seen_ids:
                        self._seen_ids.add(sid)
                        self._show(s)
            self.stat_lbl.configure(text=f"sessions: {len(self._seen_ids)}")
        except Exception:
            pass
        self.after(1200, self._poll)

    def _show(self, s):
        verdict = ""
        try:
            acts = tail(self.cfg["paths"]["actions"], 100)
            for a in acts:
                if a.get("session_id") == s.get("session_id"):
                    verdict = f"  [{a.get('verdict','?')}]"
        except Exception:
            pass
        svc = s.get("service", "?").upper()
        ip = s.get("src_ip", "?")
        creds = s.get("credentials") or []
        cmds = s.get("commands") or []
        bits = [f"{svc:5} {ip}"]
        if creds:
            bits.append(f"creds={creds[0].get('user','?')}:"
                        f"{creds[0].get('pass','?')} ×{len(creds)}")
        if cmds:
            bits.append(f"cmds={len(cmds)}")
        if s.get("uploads"):
            bits.append("payload!")
        line = "  ".join(bits) + verdict
        self._log(line)

    def _log(self, text):
        self.feed.configure(state="normal")
        self.feed.insert("end", text + "\n")
        self.feed.see("end")
        self.feed.configure(state="disabled")

    def _quit(self):
        self._stop() if self.running else None
        os._exit(0)


if __name__ == "__main__":
    App().mainloop()
