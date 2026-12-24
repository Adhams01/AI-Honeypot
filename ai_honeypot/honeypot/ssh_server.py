"""Fake SSH service — paramiko server-mode.

Captures: every credential attempt, keystroke timing (per-recv deltas →
flight-time features; multi-byte recv → paste detection), every command,
download attempts. Auth succeeds on the 3rd try to keep attackers in longer.
"""
from __future__ import annotations

import logging
import os
import re
import socket
import threading
import time

import paramiko

# suppress paramiko banner errors from port scanners (harmless noise)
logging.getLogger("paramiko.transport").setLevel(logging.CRITICAL)

from .llm_shell import FakeShell
from .quarantine import quarantine
from .schema import Session
from response import policy

ACCEPT_ON_ATTEMPT = 3
HOST_KEY_PATH = "data/host_key.pem"


def _host_key() -> paramiko.RSAKey:
    if os.path.exists(HOST_KEY_PATH):
        return paramiko.RSAKey.from_private_key_file(HOST_KEY_PATH)
    os.makedirs(os.path.dirname(HOST_KEY_PATH), exist_ok=True)
    key = paramiko.RSAKey.generate(2048)
    key.write_private_key_file(HOST_KEY_PATH)
    return key


class _Iface(paramiko.ServerInterface):
    def __init__(self, session: Session):
        self.session = session
        self.tries = 0
        self.shell_wanted = threading.Event()

    def get_banner(self):
        return ("Ubuntu 22.04.3 LTS\n", "en-US")

    def check_channel_request(self, kind, chanid):
        return paramiko.OPEN_SUCCEEDED if kind == "session" else paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_auth_password(self, username, password):
        self.session.add_cred(username, password)
        self.tries += 1
        return (paramiko.AUTH_SUCCESSFUL if self.tries >= ACCEPT_ON_ATTEMPT
                else paramiko.AUTH_FAILED)

    def check_auth_none(self, username):
        self.session.add_cred(username, "")
        return paramiko.AUTH_FAILED

    def check_channel_pty_request(self, channel, term, width, height,
                                  pixelwidth, pixelheight, modes):
        return True

    def check_channel_shell_request(self, channel):
        self.shell_wanted.set()
        return True

    def check_channel_exec_request(self, channel, command):
        # non-interactive exec e.g. `ssh host 'uname -a'` — log & answer via canned
        self.session.meta["exec_cmd"] = command.decode(errors="replace") \
            if isinstance(command, bytes) else str(command)
        return True


def _prompt(shell: FakeShell) -> str:
    return f"admin@srv-prod-01:{shell.vfs.cwd.replace('/home/admin', '~')}$ "


def _run_shell(chan, session: Session, cfg: dict, logger):
    shell = FakeShell(cfg)
    ip = session.src_ip
    chan.send("Welcome to Ubuntu 22.04.3 LTS (GNU/Linux 5.15.0-105-generic x86_64)\r\n\r\n"
              " * Documentation:  https://help.ubuntu.com\r\n"
              "Last login: Tue Oct 27 22:41:07 2026 from 10.0.2.10\r\n")
    chan.send(_prompt(shell))

    buf, last_rx = b"", time.time()
    flight_ms, paste_flags = [], []

    while True:
        try:
            data = chan.recv(1024)
        except Exception:
            break
        if not data:
            break

        now = time.time()
        flight_ms.append((now - last_rx) * 1000)
        last_rx = now
        if len(data) > 1:
            paste_flags.append(True)

        delay = policy.tarpit_delay(
            ip, cfg.get("tarpit", {}).get("base_delay_s", 0.4),
            cfg.get("tarpit", {}).get("multiplier_per_flag", 1.8),
            cfg.get("tarpit", {}).get("max_delay_s", 8.0),
            cfg.get("tarpit", {}).get("exempt_local", False))
        if delay:
            time.sleep(delay)

        if data == b"\x03":               # Ctrl-C
            chan.send("^C\r\n" + _prompt(shell))
            buf = b""
            continue
        if data == b"\x7f":               # backspace
            buf = buf[:-1]
            chan.send(b"\x08 \x08")
            continue

        # echo printable bytes once; extract complete lines from buffer
        # (scripted clients send a whole line per packet — don't rely on
        #  \r arriving alone like real keystrokes do)
        echo = re.sub(rb"[\r\n]", b"", data)
        if echo:
            chan.send(echo)
        buf += data
        done = False
        while True:
            m = re.search(rb"[\r\n]", buf)
            if not m:
                break
            line, j = buf[:m.start()], m.end()
            while j < len(buf) and buf[j:j + 1] in (b"\r", b"\n"):
                j += 1                       # swallow \r\n / \n\r pairs
            buf = buf[j:]
            cmd = line.decode("utf-8", "replace").strip()
            chan.send("\r\n")
            if cmd:
                fm = sum(flight_ms) / len(flight_ms) if flight_ms else 0.0
                session.add_command(cmd, flight_ms_mean=fm, paste=any(paste_flags))
                flight_ms.clear(); paste_flags.clear()
                out = shell.run(cmd)
                if out == "__EXIT__":
                    chan.send("logout\r\n")
                    done = True
                    break
                if out:
                    chan.send(out.replace("\n", "\r\n"))
                    if not out.endswith("\n"):
                        chan.send("\r\n")
            chan.send(_prompt(shell))
        if done:
            break

    # finalize keystroke + payload artifacts
    flights = [c.get("flight_ms_mean", 0) for c in session.commands]
    session.keystroke = {
        "n_events": len(flights),
        "flight_ms_mean": round(sum(flights) / len(flights), 1) if flights else 0.0,
        "flight_ms_std": round((sum((f - (sum(flights) / len(flights) if flights else 0)) ** 2
                                    for f in flights) / len(flights)) ** 0.5, 1) if flights else 0.0,
        "paste_ratio": round(sum(1 for c in session.commands if c.get("paste")) /
                             len(session.commands), 3) if session.commands else 0.0,
    }
    for p in shell.payload_captured:
        artifact = quarantine(b"(remote payload not fetched - honeypot)",
                              p["url"].rsplit("/", 1)[-1] or "payload",
                              cfg["paths"]["quarantine"], src_ip=ip,
                              original_cmd=p["cmd"])
        session.add_upload(artifact["filename"], artifact["sha256"], artifact["size"])
        session.meta.setdefault("payload_artifacts", []).append(artifact)

    session.close()
    logger.write(session)


def _handle_client(client: socket.socket, addr, cfg: dict, logger, host_key):
    session = Session(src_ip=addr[0], src_port=addr[1], service="ssh",
                      dst_port=cfg["ports"]["ssh"])
    session.open()
    transport = paramiko.Transport(client)
    transport.local_version = cfg["banners"]["ssh"]
    try:
        transport.add_server_key(host_key)
        iface = _Iface(session)
        transport.start_server(server=iface)
        # wait for a channel while the transport lives — a human typing
        # passwords can take minutes; a fixed short accept() timeout killed
        # real OpenSSH auth mid-typing (ssh_dispatch_run_fatal)
        chan = None
        deadline = time.time() + 180
        while chan is None and time.time() < deadline and transport.is_active():
            chan = transport.accept(5)
        if chan is None:
            session.close()
            session.meta["note"] = "banner/probe only — no channel"
            logger.write(session)
            return

        # non-interactive exec (`ssh host 'cmd'`) — answer once, then close
        iface.shell_wanted.wait(2)
        exec_cmd = session.meta.get("exec_cmd")
        if exec_cmd and not iface.shell_wanted.is_set():
            session.add_command(str(exec_cmd))
            out = FakeShell(cfg).run(str(exec_cmd))
            if out:
                chan.send(out.replace("\n", "\r\n") + "\r\n")
            chan.send_exit_status(0)
            chan.close()
            session.close()
            logger.write(session)
            return

        iface.shell_wanted.wait(15)
        chan.settimeout(300)          # idle shell -> finalize + log session
        _run_shell(chan, session, cfg, logger)
        chan.close()
    except (paramiko.SSHException, EOFError, socket.error) as e:
        if session.duration_s == 0.0:
            session.close()
            session.meta["note"] = f"dropped: {e.__class__.__name__}"
            logger.write(session)
    finally:
        try:
            transport.close()
        except Exception:
            pass
        client.close()


def serve(cfg: dict, logger, stop: threading.Event):
    host_key = _host_key()
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((cfg["host"], cfg["ports"]["ssh"]))
    sock.listen(50)
    sock.settimeout(1.0)
    print(f"[ssh]   listening on :{cfg['ports']['ssh']}  banner={cfg['banners']['ssh']}")
    while not stop.is_set():
        try:
            client, addr = sock.accept()
        except socket.timeout:
            continue
        threading.Thread(target=_handle_client,
                         args=(client, addr, cfg, logger, host_key),
                         daemon=True).start()
    sock.close()
