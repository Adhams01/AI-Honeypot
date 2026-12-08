"""Fake FTP service — enough protocol for ftp clients + Hydra FTP mode.

USER/PASS accepted on 3rd try (captures brute-force), PASV data channel for
LIST / RETR / STOR (uploads land in quarantine).
"""
from __future__ import annotations

import socket
import threading
import time

from .quarantine import quarantine
from .schema import Session
from response import policy

ACCEPT_ON_ATTEMPT = 3
FAKE_LIST = ("-rw-r--r-- 1 admin admin   220 Oct 16 12:01 index.php\r\n"
             "-rw-r--r-- 1 admin admin   341 Oct 16 12:01 config.php\r\n"
             "drwxr-xr-x 2 admin admin  4096 Oct 20 09:44 uploads\r\n"
             "-rw------- 1 admin admin    68 Oct 21 18:02 .env\r\n")
FAKE_FILES = {
    "index.php": b"<?php // srv-prod-01 landing\nrequire 'config.php';\n",
    "config.php": b"<?php\n$conn = new mysqli('10.0.2.30','webapp','w3bApp!2025','app');\n",
    ".env": b"DB_HOST=10.0.2.30\nDB_USER=webapp\nDB_PASS=w3bApp!2025\n",
}


class _Session:
    def __init__(self, conn, addr, cfg, logger):
        self.c = conn
        self.addr = addr
        self.cfg = cfg
        self.logger = logger
        self.s = Session(src_ip=addr[0], src_port=addr[1], service="ftp",
                         dst_port=cfg["ports"]["ftp"])
        self.s.open()
        self.tries = 0
        self.authed = False
        self.user = ""
        self.data_listener = None
        self._delay()

    def _delay(self):
        d = policy.tarpit_delay(self.addr[0],
                                self.cfg.get("tarpit", {}).get("base_delay_s", 0.4),
                                self.cfg.get("tarpit", {}).get("multiplier_per_flag", 1.8),
                                self.cfg.get("tarpit", {}).get("max_delay_s", 8.0))
        if d:
            time.sleep(d)

    def send(self, line: str):
        self._delay()
        self.c.sendall((line + "\r\n").encode())

    def run(self):
        self.send(f"220 {self.cfg['banners']['ftp']}")
        buf = b""
        try:
            while True:
                data = self.c.recv(1024)
                if not data:
                    break
                buf += data
                while b"\n" in buf:
                    line, buf = buf.split(b"\n", 1)
                    if not self._cmd(line.decode("utf-8", "replace").strip()):
                        return
        except (socket.error, ConnectionResetError):
            pass
        finally:
            self._finish()

    # ---------------- protocol ----------------
    def _cmd(self, line: str) -> bool:
        if not line:
            return True
        verb, _, arg = line.partition(" ")
        verb = verb.upper()
        self.s.add_command(line)

        if verb == "USER":
            self.user = arg
            self.send("331 Please specify the password.")
        elif verb == "PASS":
            self.tries += 1
            self.s.add_cred(self.user, arg)
            if self.tries >= ACCEPT_ON_ATTEMPT:
                self.authed = True
                self.send(f"230 Login successful.")
            else:
                self.send("530 Login incorrect.")
        elif verb == "SYST":
            self.send("215 UNIX Type: L8")
        elif verb == "FEAT":
            self.send("211-Features:\r\n PASV\r\n UTF8\r\n211 End")
        elif verb == "PWD":
            self.send('257 "/var/www/html" is the current directory')
        elif verb == "CWD":
            self.send("250 Directory successfully changed.")
        elif verb == "TYPE":
            self.send("200 Switching to Binary mode." if arg.upper() == "I"
                      else "200 Switching to ASCII mode.")
        elif verb in ("OPTS", "NOOP"):
            self.send("200 Always in UTF8 mode." if verb == "OPTS" else "200 NOOP ok.")
        elif verb == "PASV":
            self._pasv()
        elif verb == "EPSV":
            self._epsv()
        elif verb == "LIST" or verb == "NLST":
            self._data_send(FAKE_LIST.encode())
            self.send("150 Here comes the directory listing.\r\n226 Directory send OK.")
        elif verb == "RETR":
            content = FAKE_FILES.get(arg.strip(), None)
            if content is None:
                self.send("550 Failed to open file.")
            else:
                self._data_send(content)
                self.send("150 Opening BINARY mode data connection.\r\n226 Transfer complete.")
        elif verb == "STOR":
            data = self._data_recv()
            art = quarantine(data or b"", arg.strip() or "upload.bin",
                             self.cfg["paths"]["quarantine"], src_ip=self.addr[0],
                             original_cmd=line)
            self.s.add_upload(art["filename"], art["sha256"], art["size"])
            self.s.meta.setdefault("payload_artifacts", []).append(art)
            self.send("150 Ok to send data.\r\n226 Transfer complete.")
        elif verb == "QUIT":
            self.send("221 Goodbye.")
            return False
        else:
            self.send(f"502 Command not implemented ({verb}).")
        return True

    # ---------------- PASV data channel ----------------
    def _pasv(self):
        self.data_listener = socket.socket()
        self.data_listener.bind((self.c.getsockname()[0], 0))
        self.data_listener.listen(1)
        port = self.data_listener.getsockname()[1]
        host = self.c.getsockname()[0].replace(".", ",")
        self.send(f"227 Entering Passive Mode ({host},{port // 256},{port % 256}).")

    def _epsv(self):
        self.data_listener = socket.socket()
        self.data_listener.bind((self.c.getsockname()[0], 0))
        self.data_listener.listen(1)
        port = self.data_listener.getsockname()[1]
        self.send(f"229 Entering Extended Passive Mode (|||{port}|)")

    def _data_accept(self):
        if not self.data_listener:
            return None
        self.data_listener.settimeout(5)
        try:
            d, _ = self.data_listener.accept()
            return d
        except socket.timeout:
            return None
        finally:
            self.data_listener.close()
            self.data_listener = None

    def _data_send(self, payload: bytes):
        d = self._data_accept()
        if d:
            d.sendall(payload)
            d.close()

    def _data_recv(self) -> bytes:
        d = self._data_accept()
        if not d:
            return b""
        chunks = []
        d.settimeout(5)
        try:
            while True:
                c = d.recv(4096)
                if not c:
                    break
                chunks.append(c)
        except socket.timeout:
            pass
        d.close()
        return b"".join(chunks)

    def _finish(self):
        self.s.close()
        self.logger.write(self.s)
        try:
            self.c.close()
        except Exception:
            pass


def serve(cfg: dict, logger, stop: threading.Event):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((cfg["host"], cfg["ports"]["ftp"]))
    sock.listen(50)
    sock.settimeout(1.0)
    print(f"[ftp]   listening on :{cfg['ports']['ftp']}  banner={cfg['banners']['ftp']}")
    while not stop.is_set():
        try:
            client, addr = sock.accept()
        except socket.timeout:
            continue
        threading.Thread(target=lambda c=client, a=addr: _Session(c, a, cfg, logger).run(),
                         daemon=True).start()
    sock.close()
