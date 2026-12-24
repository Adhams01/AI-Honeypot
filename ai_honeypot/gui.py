"""AI Honeypot Console — desktop launcher (customtkinter, dark theme).

Pick which honeypot service(s) to run, press START, fire canned attacks,
watch sessions + ML verdicts arrive live.

  python gui.py        (or double-click "AI Honeypot Console" shortcut)
"""
from __future__ import annotations

import os
import sys
import threading
import webbrowser

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import customtkinter as ctk                          # noqa: E402

from honeypot.server import load_config, start_all   # noqa: E402
from honeypot.logger import tail                     # noqa: E402
from response.engine import ResponseEngine           # noqa: E402
from attacks import simulator                        # noqa: E402

BG      = "#0b0f17"
PANEL   = "#131a26"
CARD    = "#1a2332"
BORDER  = "#2a3548"
ACCENT  = "#34d399"   # emerald
TEAL    = "#2dd4bf"
WARN    = "#f87171"
AMBER   = "#fbbf24"
DIM     = "#7d8aa0"
TEXT    = "#e6edf3"

SERVICES = [
    ("ssh",  "SSH",  "Fake OpenSSH — credentials, keystroke timing, fake shell"),
    ("ftp",  "FTP",  "Fake vsftpd — USER/PASS brute force, upload capture"),
    ("http", "HTTP", "Fake CMS login — credential capture, dir-busting"),
]

ATTACKS = [
    ("recon",            "Recon",       "ssh"),
    ("brute_force_ssh",  "SSH brute",   "ssh"),
    ("web_recon",        "Dir scan",    "http"),
    ("brute_force_http", "HTTP brute",  "http"),
    ("brute_force_ftp",  "FTP brute",   "ftp"),
    ("dos_attempt",      "Slowloris",   "http"),
]


class App(ctk.CTk):
    def __init__(self):
        super().__init__()
        self.title("AI Honeypot Console")
        self.geometry("1020x620")
        self.minsize(900, 540)
        ctk.set_appearance_mode("dark")
        self.configure(fg_color=BG)

        self.cfg = load_config()
        self.stop_event = None
        self.engine = None
        self.running = False
        self._seen = 0

        self._build()
        self._poll()
        self.protocol("WM_DELETE_WINDOW", self._quit)
        # force the window to the front shortly after launch so it can't hide behind the terminal
        self.after(400, self._focus_front)

    def _focus_front(self):
        try:
            self.lift()
            self.focus_force()
        except Exception:
            pass

    # ---------------- layout ----------------
    def _build(self):
        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(0, weight=1)

        # ---------- sidebar ----------
        side = ctk.CTkFrame(self, width=290, corner_radius=0,
                            fg_color=PANEL, border_width=0)
        side.grid(row=0, column=0, sticky="nsew")
        side.grid_propagate(False)

        ctk.CTkLabel(side, text="◉", font=("Segoe UI", 40),
                     text_color=ACCENT).pack(pady=(24, 0))
        ctk.CTkLabel(side, text="AI Honeypot", font=("Segoe UI", 20, "bold"),
                     text_color=TEXT).pack()
        ctk.CTkLabel(side, text="deception · ML · response",
                     font=("Segoe UI", 11), text_color=DIM).pack(pady=(0, 16))

        def section(t):
            ctk.CTkLabel(side, text=t.upper(), font=("Segoe UI", 10, "bold"),
                         text_color=DIM).pack(anchor="w", padx=22, pady=(12, 6))

        section("Services")
        self.svc_vars = {}
        for key, name, desc in SERVICES:
            self._service_row(side, key, name, desc)

        section("Mode")
        self.adv_var = ctk.BooleanVar(value=False)
        ctk.CTkSwitch(side, text="Advanced — dashboard + auto-response",
                      variable=self.adv_var, font=("Segoe UI", 12),
                      text_color=TEXT, progress_color=ACCENT,
                      command=self._adv_changed).pack(anchor="w", padx=22, pady=4)
        ctk.CTkLabel(side, text="Off = honeypot + ML verdicts only",
                     font=("Segoe UI", 10), text_color=DIM,
                     wraplength=250).pack(anchor="w", padx=22)

        self.start_btn = ctk.CTkButton(
            side, text="▶   START", height=48, corner_radius=12,
            font=("Segoe UI", 15, "bold"), fg_color=ACCENT,
            text_color="#06251c", hover_color="#5eead4",
            command=self._toggle)
        self.start_btn.pack(fill="x", padx=20, pady=(22, 8))

        self.llm_lbl = ctk.CTkLabel(side, text="LLM shell: off (canned)",
                                    font=("Segoe UI", 10), text_color=DIM,
                                    wraplength=250, justify="left")
        self.llm_lbl.pack(padx=20, anchor="w")

        # ---------- main ----------
        main = ctk.CTkFrame(self, fg_color=BG)
        main.grid(row=0, column=1, sticky="nsew")
        main.grid_columnconfigure(0, weight=1)
        main.grid_rowconfigure(2, weight=1)

        # status bar
        bar = ctk.CTkFrame(main, fg_color=PANEL, corner_radius=12,
                           border_color=BORDER, border_width=1, height=58)
        bar.grid(row=0, column=0, sticky="ew", padx=14, pady=(14, 8))
        bar.grid_propagate(False)
        self.dot = ctk.CTkLabel(bar, text="●", font=("Segoe UI", 18),
                                text_color=DIM)
        self.dot.pack(side="left", padx=(14, 6))
        self.status_lbl = ctk.CTkLabel(bar, text="Stopped",
                                       font=("Segoe UI", 14, "bold"),
                                       text_color=DIM)
        self.status_lbl.pack(side="left")
        self.sub_lbl = ctk.CTkLabel(bar, text="", font=("Segoe UI", 11),
                                    text_color=DIM)
        self.sub_lbl.pack(side="left", padx=(10, 0))
        self.dash_btn = ctk.CTkButton(
            bar, text="Dashboard ↗", width=110, height=30, corner_radius=8,
            fg_color=CARD, border_color=BORDER, border_width=1,
            text_color=TEAL, hover_color=BORDER,
            command=lambda: webbrowser.open(
                f"http://localhost:{self.cfg['ports']['dashboard']}"))
        self.dash_btn.pack(side="right", padx=12)
        self.stat_lbl = ctk.CTkLabel(bar, text="0 sessions",
                                     font=("Segoe UI", 12), text_color=DIM)
        self.stat_lbl.pack(side="right", padx=8)

        # attack row
        atk = ctk.CTkFrame(main, fg_color=BG)
        atk.grid(row=1, column=0, sticky="ew", padx=14)
        ctk.CTkLabel(atk, text="ATTACK", font=("Segoe UI", 10, "bold"),
                     text_color=DIM).pack(side="left", padx=(2, 12), pady=6)
        self.atk_btns = []          # (button, required_service)
        for label, name, svc in ATTACKS:
            b = ctk.CTkButton(atk, text=name, width=104, height=32,
                              corner_radius=9, fg_color=CARD,
                              border_color=BORDER, border_width=1,
                              hover_color=BORDER, text_color=AMBER,
                              state="disabled",
                              command=lambda l=label: self._attack(l))
            b.pack(side="left", padx=3)
            self.atk_btns.append((b, svc))
        wave = ctk.CTkButton(atk, text="⚡ Wave", width=96, height=32,
                             corner_radius=9, fg_color="#3d2f10",
                             border_color="#7a5b1e", border_width=1,
                             text_color=AMBER, hover_color="#4a3a1e",
                             state="disabled",
                             command=lambda: self._attack("wave"))
        wave.pack(side="left", padx=3)
        self.atk_btns.append((wave, None))   # wave needs any service
        clear = ctk.CTkButton(atk, text="🧹 Clear", width=80, height=32,
                              corner_radius=9, fg_color=CARD,
                              border_color=BORDER, border_width=1,
                              hover_color=BORDER, text_color=WARN,
                              command=self._clear_logs)
        clear.pack(side="left", padx=(10, 3))

        # feed
        self.feed = ctk.CTkTextbox(main, font=("Consolas", 11.5),
                                   fg_color=PANEL, text_color=TEXT,
                                   border_color=BORDER, border_width=1,
                                   corner_radius=12, wrap="none")
        self.feed.grid(row=2, column=0, sticky="nsew", padx=14, pady=(8, 14))
        self.feed.insert("end",
                         "  AI Honeypot Console\n"
                         "  ─────────────────────────────────────────────\n"
                         "  Tick services → START → fire an attack.\n"
                         "  Each session lands here with the ML verdict.\n")
        self.feed.configure(state="disabled")

        self.dash_btn.configure(state="disabled")

    def _service_row(self, parent, key, name, desc):
        var = ctk.BooleanVar(value=(key == "ssh"))
        self.svc_vars[key] = var
        card = ctk.CTkFrame(parent, fg_color=CARD, corner_radius=10,
                            border_color=BORDER, border_width=1)
        card.pack(fill="x", padx=20, pady=4)
        port = self.cfg["ports"][key]
        head = ctk.CTkFrame(card, fg_color="transparent")
        head.pack(fill="x", padx=12, pady=(9, 0))
        ctk.CTkLabel(head, text=f"{name}  :{port}",
                     font=("Segoe UI", 13, "bold"), text_color=TEXT,
                     anchor="w").pack(side="left")
        ctk.CTkSwitch(head, text="", variable=var, width=44,
                      progress_color=ACCENT).pack(side="right")
        ctk.CTkLabel(card, text=desc, font=("Segoe UI", 10),
                     text_color=DIM, wraplength=230,
                     justify="left").pack(anchor="w", padx=12, pady=(0, 9))

    def _adv_changed(self):
        if self.running:
            self._log("! advanced mode applies on next START")

    # ---------------- control ----------------
    def _toggle(self):
        self._stop() if self.running else self._start()

    def _start(self):
        services = tuple(k for k, v in self.svc_vars.items() if v.get())
        if not services:
            self._log("! pick at least one service")
            return
        self.stop_event, self.logger, _ = start_all(
            self.cfg, services=services)
        adv = self.adv_var.get()
        pred = None
        try:
            from ml.predict import Predictor
            pred = Predictor(os.path.join(
                self.cfg["paths"]["artifacts"], "model.joblib"))
        except Exception:
            pass
        self.engine = ResponseEngine(self.cfg, predictor=pred,
                                     act_enabled=adv)
        self.engine.start_background()
        if adv:
            from dashboard.app import serve as dash_serve
            threading.Thread(target=dash_serve, args=(self.cfg,),
                             daemon=True).start()
            self.dash_btn.configure(state="normal")
        self.running = True
        self._running_services = set(services)
        self.start_btn.configure(text="■   STOP", fg_color=WARN,
                                 text_color="#2a0d0d", hover_color="#fca5a5")
        self.dot.configure(text_color=ACCENT)
        self.status_lbl.configure(text="Live", text_color=ACCENT)
        self.sub_lbl.configure(
            text="  ·  ".join(f"{s.upper()} :{self.cfg['ports'][s]}"
                             for s in services)
            + ("   + dashboard" if adv else ""))
        for b, svc in self.atk_btns:
            b.configure(state="normal" if svc is None or svc in services
                        else "disabled")
        self._log(f"* honeypot up: {', '.join(services).upper()}"
                  + ("  |  advanced mode" if adv else "  |  core mode"))

    def _stop(self):
        if self.engine:
            self.engine.stop()
        if self.stop_event:
            self.stop_event.set()
        self.running = False
        self.start_btn.configure(text="▶   START", fg_color=ACCENT,
                                 text_color="#06251c", hover_color="#5eead4")
        self.dot.configure(text_color=DIM)
        self.status_lbl.configure(text="Stopped", text_color=DIM)
        self.sub_lbl.configure(text="")
        self.dash_btn.configure(state="disabled")
        for b, _svc in self.atk_btns:
            b.configure(state="disabled")
        self._log("* stopped")

    def _attack(self, label):
        def run():
            try:
                if label == "wave":
                    # fire every attack whose service is actually running
                    for lbl, (_fn, svc) in simulator.LIVE_ATTACKS.items():
                        if svc in self._running_services:
                            simulator.live_one(lbl, "127.0.0.1",
                                               self.cfg["ports"])
                else:
                    simulator.live_one(label, "127.0.0.1", self.cfg["ports"])
            except Exception as e:
                self.after(0, self._log, f"! attack '{label}' failed: {e}")
        threading.Thread(target=run, daemon=True).start()
        self._log(f"> {label} → 127.0.0.1")

    # ---------------- live feed ----------------
    def _poll(self):
        try:
            sessions = tail(self.cfg["paths"]["logs"], 300)
            if len(sessions) > self._seen:
                verdicts = {}
                try:
                    for a in tail(self.cfg["paths"]["actions"], 200):
                        verdicts[a.get("session_id")] = a.get("verdict", "?")
                except Exception:
                    pass
                for s in sessions[self._seen:]:
                    self._show(s, verdicts.get(s.get("session_id")))
                self._seen = len(sessions)
            self.stat_lbl.configure(text=f"{len(sessions)} sessions")
        except Exception:
            pass
        self.after(1200, self._poll)

    def _show(self, s, verdict=None):
        verdict_txt = f"   [{verdict}]" if verdict else ""
        svc = s.get("service", "?").upper()
        ip = s.get("src_ip", "?")
        creds = s.get("credentials") or []
        cmds = s.get("commands") or []
        bits = [f"{svc:4} {ip:16}"]
        if creds:
            bits.append(f"{creds[0].get('user','?')}:{creds[0].get('pass','?')}"
                        f" ×{len(creds)}")
        if cmds:
            bits.append(f"{len(cmds)} cmds")
        if s.get("uploads"):
            bits.append("PAYLOAD")
        if s.get("http_requests"):
            bits.append(f"{len(s['http_requests'])} reqs")
        line = "  ".join(bits) + verdict_txt
        if s.get("uploads"):
            line = "  " + line
        self._log(line)

    def _log(self, text):
        self.feed.configure(state="normal")
        self.feed.insert("end", text + "\n")
        self.feed.see("end")
        self.feed.configure(state="disabled")

    def _clear_logs(self):
        """Archive + reset session/action logs so the feed/dashboard start clean."""
        import time as _t
        ts = _t.strftime("%Y%m%d_%H%M%S")
        for key in ("logs", "actions"):
            path = self.cfg["paths"][key]
            if os.path.exists(path) and os.path.getsize(path) > 0:
                try:
                    os.replace(path, f"{path}.{ts}.bak")
                except OSError:
                    open(path, "w").close()
        self._seen = 0
        self.feed.configure(state="normal")
        self.feed.delete("1.0", "end")
        self.feed.insert("end", "  logs cleared — feed is live\n")
        self.feed.configure(state="disabled")
        self._log("  [system] logs archived + feed cleared")
        self.stat_lbl.configure(text="0 sessions")

    def _quit(self):
        self._stop() if self.running else None
        os._exit(0)


if __name__ == "__main__":
    App().mainloop()
