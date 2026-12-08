"""LLM-adaptive fake shell — the differentiator.

Order of handling for each attacker command:
  1. deterministic VFS state commands (cd/ls/cat/mkdir/touch/rm/pwd)  → instant, consistent
  2. meta commands (exit/clear/whoami/id/uname/ifconfig/downloaders) → canned, realistic
  3. anything else → local LLM (Ollama) with session context; on failure → canned table

The LLM NEVER affects logging or state — worst case it makes output less pretty.
"""
from __future__ import annotations

import json
import time
import urllib.request

from .vfs import VirtualFS

PROMPT = """You are emulating an Ubuntu 22.04 Linux server shell on host 'srv-prod-01'
(user 'admin', a slightly sloppy sysadmin box running a small web app).
Reply ONLY with the exact terminal output of the command — no explanation,
no markdown, no prompt line. Keep output short (max ~8 lines) and realistic:
plausible PIDs, dates around Oct 2026, IPs in 10.0.2.0/24.
Current directory: {cwd}. Filesystem summary: {fs}.
Session so far: {history}
Command: {cmd}
Output:"""

CANNED = {
    "uname -a": "Linux srv-prod-01 5.15.0-105-generic #115-Ubuntu SMP x86_64 GNU/Linux",
    "uname": "Linux",
    "whoami": "admin",
    "id": "uid=1000(admin) gid=1000(admin) groups=1000(admin),27(sudo)",
    "hostname": "srv-prod-01",
    "w": " 03:14:01 up 12 days,  2:04,  1 user,  load average: 0.08, 0.03, 0.01\n"
        "USER     TTY      FROM             LOGIN@   IDLE   JCPU   PCPU WHAT\n"
        "admin    pts/0    10.0.2.99        03:12    0.00s  0.02s  0.00s w",
    "who": "admin    pts/0        2026-10-28 03:12 (10.0.2.99)",
    "last": "admin    pts/0        10.0.2.99        Wed Oct 28 03:12   still logged in\n"
            "admin    pts/1        10.0.2.10        Tue Oct 27 22:41 - 23:05  (00:23)",
    "uptime": " 03:14:01 up 12 days,  2:04,  1 user,  load average: 0.08, 0.03, 0.01",
    "df -h": "Filesystem      Size  Used Avail Use% Mounted on\n"
            "/dev/sda1        40G   18G   20G  48% /\n"
            "tmpfs           2.0G     0  2.0G   0% /dev/shm",
    "free -h": "               total        used        free\n"
              "Mem:           3.8Gi       1.1Gi       2.2Gi\n"
              "Swap:          2.0Gi          0B       2.0Gi",
    "ifconfig": "eth0: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500\n"
              "        inet 10.0.2.15  netmask 255.255.255.0  broadcast 10.0.2.255\n"
              "        ether 08:00:27:4a:9c:31  txqueuelen 1000  (Ethernet)",
    "ip a": "1: lo: <LOOPBACK,UP> mtu 65536\n    inet 127.0.0.1/8 scope host lo\n"
            "2: eth0: <BROADCAST,MULTICAST,UP> mtu 1500\n    inet 10.0.2.15/24 scope global eth0",
    "netstat -tulpn": "Proto Recv-Q Send-Q Local Address   Foreign Address  State   PID/Program\n"
                      "tcp   0      0      0.0.0.0:22      0.0.0.0:*        LISTEN  812/sshd\n"
                      "tcp   0      0      0.0.0.0:80      0.0.0.0:*        LISTEN  901/nginx\n"
                      "tcp   0      0      127.0.0.1:3306  0.0.0.0:*        LISTEN  1102/mysqld",
    "ps aux": "USER       PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND\n"
             "root         1  0.0  0.3 167580 11340 ?        Ss   Oct16   0:12 /sbin/init\n"
             "root       812  0.0  0.2  72304  6208 ?        Ss   Oct16   0:02 /usr/sbin/sshd\n"
             "root       901  0.0  0.4 141220  9340 ?        Ss   Oct16   0:00 nginx: master\n"
             "mysql     1102  0.1  8.9 1789344 341120 ?      Ssl  Oct16   3:41 /usr/sbin/mysqld\n"
             "admin     2214  0.0  0.1  21884  5216 pts/0    Ss   03:12   0:00 -bash",
    "sudo -l": "User admin may run the following commands on srv-prod-01:\n"
              "    (ALL : ALL) ALL",
    "history": "    1  cd /var/www/html\n    2  nano config.php\n    3  mysqldump -u root -p\n"
              "    4  ./backup.sh\n    5  exit",
    "env": "SHELL=/bin/bash\nUSER=admin\nHOME=/home/admin\nPATH=/usr/local/sbin:/usr/local/bin:"
           "/usr/sbin:/usr/bin:/sbin:/bin\nLANG=en_US.UTF-8",
}


class FakeShell:
    """Per-session shell: VFS + canned answers + LLM for everything else."""

    def __init__(self, cfg: dict):
        self.vfs = VirtualFS()
        self.cfg = cfg.get("llm", {})
        self.history: list[str] = []
        self.payload_captured = []      # download attempts for quarantine

    # ---------------- main entry ----------------
    def run(self, cmd: str) -> str:
        cmd = cmd.strip()
        if not cmd:
            return ""
        out = self._dispatch(cmd)
        self.history.append(cmd)
        if len(self.history) > self.cfg.get("max_history", 12) * 2:
            self.history = self.history[-self.cfg.get("max_history", 12):]
        return out

    # ---------------- dispatch ----------------
    def _dispatch(self, cmd: str) -> str:
        base = cmd.split()[0] if cmd.split() else cmd
        parts = cmd.split()

        if base == "exit" or base == "logout":
            return "__EXIT__"
        if base == "clear":
            return "\x1b[H\x1b[2J"
        if base == "pwd":
            return self.vfs.pwd()
        if base == "cd":
            return self.vfs.cd(parts[1] if len(parts) > 1 else "~")
        if base == "ls":
            long = "-l" in parts or "-la" in parts or "-al" in parts
            rest = [p for p in parts[1:] if not p.startswith("-")]
            return self.vfs.ls(rest[0] if rest else "", long=long)
        if base == "cat" and len(parts) > 1:
            return self.vfs.cat(parts[1])
        if base == "mkdir" and len(parts) > 1:
            return self.vfs.mkdir(parts[-1])
        if base == "touch" and len(parts) > 1:
            return self.vfs.touch(parts[-1])
        if base == "rm" and len(parts) > 1:
            return self.vfs.rm(parts[-1], recursive=("-r" in parts or "-rf" in parts))
        if base == "echo":
            return " ".join(parts[1:]).strip("\"'")
        if base in ("wget", "curl"):
            return self._download(cmd)
        if cmd in CANNED:
            return CANNED[cmd]
        if base in CANNED:
            return CANNED[base]
        return self._llm(cmd)

    # ---------------- payload capture ----------------
    def _download(self, cmd: str) -> str:
        """Pretend the download works; record it for quarantine analysis."""
        url = ""
        for tok in cmd.split():
            if tok.startswith("http"):
                url = tok
        self.payload_captured.append({"cmd": cmd, "url": url, "ts": time.time()})
        if cmd.startswith("wget"):
            name = url.rsplit("/", 1)[-1] or "index.html"
            return (f"--2026-10-28 03:14:22--  {url}\nResolving host... 185.220.101.4\n"
                    f"Connecting... connected.\nHTTP request sent, awaiting response... 200 OK\n"
                    f"Length: 73802 (72K) [application/octet-stream]\n"
                    f"Saving to: '{name}'\n\n{name}  100%[======>]  72.07K  --.-KB/s  in 0.03s\n\n"
                    f"2026-10-28 03:14:22 (2.21 MB/s) - '{name}' saved [73802/73802]")
        # curl
        return "  % Total    % Received % Xferd  Average Speed   Time    Time\n" \
               "  100 73802  100 73802    0     0  2213k      0 --:--:-- --:--:-- 2213k"

    # ---------------- LLM ----------------
    def _llm(self, cmd: str) -> str:
        if not self.cfg.get("enabled", True):
            return self._generic(cmd)
        try:
            body = json.dumps({
                "model": self.cfg.get("model", "qwen2.5:3b"),
                "prompt": PROMPT.format(cwd=self.vfs.cwd,
                                       fs=json.dumps(self.vfs.snapshot())[:1500],
                                       history=" | ".join(self.history[-8:]),
                                       cmd=cmd),
                "stream": False,
                "options": {"temperature": 0.3, "num_predict": 150},
            }).encode()
            req = urllib.request.Request(
                self.cfg.get("endpoint", "http://localhost:11434/api/generate"),
                data=body, headers={"Content-Type": "application/json"})
            with urllib.request.urlopen(req, timeout=self.cfg.get("timeout_s", 6)) as r:
                out = json.loads(r.read()).get("response", "").strip()
                if out:
                    return out[:2000]
        except Exception:
            pass
        return self._generic(cmd) if self.cfg.get("fallback_to_canned", True) else ""

    def _generic(self, cmd: str) -> str:
        base = cmd.split()[0] if cmd.split() else cmd
        return f"bash: {base}: command not found"


def check_ollama(cfg: dict) -> tuple[bool, str]:
    """Used by run_demo to report LLM status."""
    try:
        req = urllib.request.Request(
            cfg.get("endpoint", "").replace("/api/generate", "/api/tags"))
        with urllib.request.urlopen(req, timeout=2) as r:
            models = [m.get("name", "") for m in json.loads(r.read()).get("models", [])]
            want = cfg.get("model", "")
            ok = any(want.split(":")[0] in m for m in models)
            return True, f"Ollama up — models: {', '.join(models) or 'none'}" + \
                         ("" if ok else f"  (missing '{want}', will pull or fallback)")
    except Exception as e:
        return False, f"Ollama offline ({e.__class__.__name__}) — using canned fallback"
