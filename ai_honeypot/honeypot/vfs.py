"""Virtual filesystem — keeps fake state coherent per session (mkdir/cd/ls persist).

Deterministic state commands live here; the LLM shell only narrates around them.
"""
from __future__ import annotations

SEED_TREE = {
    "/": ["home", "etc", "var", "usr", "tmp", "root", "opt"],
    "/home": ["admin", "backup"],
    "/home/admin": [".bash_history", "notes.txt", "backup.sh", "id_rsa"],
    "/home/backup": ["db_dump_2025.sql", "www.tar.gz"],
    "/etc": ["passwd", "shadow", "hosts", "ssh", "nginx"],
    "/var": ["log", "www", "backups"],
    "/var/log": ["auth.log", "syslog", "nginx"],
    "/var/www": ["html"],
    "/var/www/html": ["index.php", "config.php", ".env"],
    "/tmp": [".X11-unix", "systemd-private-9f2c"],
    "/root": ["flag.txt", "deploy.sh"],
    "/opt": ["monitoring", "scripts"],
    "/opt/scripts": ["healthcheck.sh", "rotate_logs.sh"],
}

SEED_FILES = {
    "/etc/passwd": "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
                   "admin:x:1000:1000:admin:/home/admin:/bin/bash\n"
                   "backup:x:1001:1001::/home/backup:/bin/sh\n",
    "/etc/hosts": "127.0.0.1 localhost\n10.0.2.15 srv-prod-01\n",
    "/home/admin/notes.txt": "TODO: rotate db creds — staging uses Summer2025!\n"
                           "prod db: 10.0.2.30:3306\n",
    "/home/admin/backup.sh": "#!/bin/bash\nmysqldump -u root -p's3cret!' --all-databases | gzip > "
                            "/home/backup/db_dump_$(date +%F).sql.gz\n",
    "/var/www/html/.env": "DB_HOST=10.0.2.30\nDB_USER=webapp\nDB_PASS=w3bApp!2025\n"
                          "APP_ENV=production\n",
    "/root/flag.txt": "nice try — this is a honeypot :)\n",
    "/home/admin/id_rsa": "-----BEGIN OPENSSH PRIVATE KEY-----\n"
                          "b3BlbnNzaC1rZXktdjEAAAAA...(truncated)\n"
                          "-----END OPENSSH PRIVATE KEY-----\n",
    "/var/www/html/config.php": "<?php\n$conn = new mysqli('10.0.2.30','webapp','w3bApp!2025','app');\n",
    "/var/log/auth.log": "Oct 27 03:12:44 srv-prod-01 sshd[2214]: Failed password for admin from "
                         "10.0.2.99 port 51822 ssh2\n",
}


class VirtualFS:
    def __init__(self):
        # deep copy so each session gets its own mutable view
        self.dirs = {k: list(v) for k, v in SEED_TREE.items()}
        self.files = dict(SEED_FILES)
        self.cwd = "/home/admin"

    # ---- helpers ----
    def _norm(self, path: str) -> str:
        if not path:
            return self.cwd
        if path == "~":
            return "/home/admin"
        if path.startswith("~"):
            path = "/home/admin" + path[1:]
        if not path.startswith("/"):
            path = self.cwd.rstrip("/") + "/" + path
        parts = []
        for p in path.split("/"):
            if p in ("", "."):
                continue
            if p == "..":
                if parts:
                    parts.pop()
            else:
                parts.append(p)
        return "/" + "/".join(parts)

    def is_dir(self, path: str) -> bool:
        return self._norm(path) in self.dirs

    def is_file(self, path: str) -> bool:
        return self._norm(path) in self.files

    def exists(self, path: str) -> bool:
        p = self._norm(path)
        return p in self.dirs or p in self.files

    # ---- commands ----
    def pwd(self) -> str:
        return self.cwd

    def cd(self, path: str) -> str:
        p = self._norm(path)
        if p in self.dirs:
            self.cwd = p
            return ""
        if p in self.files:
            return f"bash: cd: {path}: Not a directory"
        return f"bash: cd: {path}: No such file or directory"

    def ls(self, path: str = "", long: bool = False) -> str:
        p = self._norm(path) if path else self.cwd
        if p in self.files:
            return self._fmt_file(p) if long else p.split("/")[-1]
        if p not in self.dirs:
            return f"ls: cannot access '{path}': No such file or directory"
        items = sorted(self.dirs[p])
        if not long:
            return "  ".join(items) if items else ""
        lines = []
        for name in items:
            child = (p.rstrip("/") + "/" + name) or "/"
            if child in self.dirs:
                lines.append(f"drwxr-xr-x 2 admin admin 4096 Oct 27 03:12 {name}")
            else:
                sz = len(self.files.get(child, ""))
                lines.append(f"-rw-r--r-- 1 admin admin {sz} Oct 27 03:12 {name}")
        return "\n".join(lines)

    def _fmt_file(self, p):
        return f"-rw-r--r-- 1 admin admin {len(self.files.get(p,''))} Oct 27 03:12 {p.split('/')[-1]}"

    def cat(self, path: str) -> str:
        p = self._norm(path)
        if p in self.files:
            return self.files[p].rstrip("\n")
        if p in self.dirs:
            return f"cat: {path}: Is a directory"
        return f"cat: {path}: No such file or directory"

    def mkdir(self, path: str) -> str:
        p = self._norm(path)
        if self.exists(p):
            return f"mkdir: cannot create directory '{path}': File exists"
        parent = p.rsplit("/", 1)[0] or "/"
        if parent not in self.dirs:
            return f"mkdir: cannot create directory '{path}': No such file or directory"
        self.dirs[p] = []
        self.dirs[parent].append(p.split("/")[-1])
        return ""

    def touch(self, path: str) -> str:
        p = self._norm(path)
        parent = p.rsplit("/", 1)[0] or "/"
        if parent not in self.dirs:
            return f"touch: cannot touch '{path}': No such file or directory"
        if p not in self.files:
            self.files[p] = ""
            self.dirs[parent].append(p.split("/")[-1])
        return ""

    def rm(self, path: str, recursive: bool = False) -> str:
        p = self._norm(path)
        if p in self.files:
            del self.files[p]
            self.dirs[p.rsplit("/", 1)[0] or "/"].remove(p.split("/")[-1])
            return ""
        if p in self.dirs:
            if self.dirs[p] and not recursive:
                return f"rm: cannot remove '{path}': Directory not empty"
            del self.dirs[p]
            self.dirs[p.rsplit("/", 1)[0] or "/"].remove(p.split("/")[-1])
            return ""
        return f"rm: cannot remove '{path}': No such file or directory"

    def snapshot(self) -> dict:
        """State summary given to the LLM for context."""
        return {"cwd": self.cwd,
                "dirs": {k: v[:] for k, v in list(self.dirs.items())[:40]}}
