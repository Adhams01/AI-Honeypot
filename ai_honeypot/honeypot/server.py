"""Run all honeypot services in background threads."""
from __future__ import annotations

import threading

import yaml

from . import ftp_server, http_server, ssh_server
from .logger import SessionLogger
from .llm_shell import check_ollama


def load_config(path: str = "config.yaml") -> dict:
    with open(path, encoding="utf-8") as f:
        return yaml.safe_load(f)


def start_all(cfg: dict | None = None, logger: SessionLogger | None = None,
              services=("ssh", "ftp", "http")) -> tuple[threading.Event, SessionLogger, list[threading.Thread]]:
    cfg = cfg or load_config()
    logger = logger or SessionLogger(cfg["paths"]["logs"])
    stop = threading.Event()
    threads = []

    runners = {"ssh": ssh_server.serve, "ftp": ftp_server.serve, "http": http_server.serve}
    for name in services:
        t = threading.Thread(target=runners[name], args=(cfg, logger, stop),
                             daemon=True, name=f"hp-{name}")
        t.start()
        threads.append(t)

    ok, msg = check_ollama(cfg.get("llm", {}))
    print(f"[llm]   {msg}")
    return stop, logger, threads
