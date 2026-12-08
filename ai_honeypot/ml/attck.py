"""MITRE ATT&CK tactic tagging — rule/keyword mapping per session.

Gives every session a SOC-style tactic label (the 'why we care' layer on top
of the ML verdict).
"""
from __future__ import annotations

RULES = [
    ("TA0043 Reconnaissance", lambda s: s.get("banner_grabbed") or
        _paths(s, ("/robots", "/server-status", "/.git")) or
        s.get("meta", {}).get("exec_cmd") in ("uname -a",)),
    ("TA0007 Discovery", lambda s: _cmds(s, ("whoami", "id", "uname", "ifconfig", "ip a",
                                             "netstat", "ps aux", "df", "ls", "cat /etc/passwd"))),
    ("TA0006 Credential Access", lambda s: len(s.get("credentials", [])) >= 10 or
        _cmds(s, ("cat /etc/shadow", "cat .env", "id_rsa", "unshadow"))),
    ("TA0002 Execution", lambda s: _cmds(s, ("./", "bash", "sh ", "chmod +x",
                                             "python", "perl", "curl", "wget"))),
    ("TA0003 Persistence", lambda s: _cmds(s, ("crontab", "systemctl enable",
                                               ".bashrc", "authorized_keys"))),
    ("TA0010 Exfiltration", lambda s: _cmds(s, ("tar czf", "nc ", "/dev/tcp",
                                                "scp ", "mysqldump")) or
        len(s.get("uploads", [])) > 0),
    ("TA0040 Impact", lambda s: (s.get("connections_count", 1) >= 20) or
        s.get("meta", {}).get("dos_kind") is not None or
        _cmds(s, ("rm -rf", "dd if=", ":(){"))),
    ("TA0001 Initial Access", lambda s: len(s.get("credentials", [])) >= 1),
]


def _cmds(s: dict, needles) -> bool:
    blob = " ".join(c.get("cmd", "") for c in s.get("commands", [])).lower()
    return any(n in blob for n in needles)


def _paths(s: dict, needles) -> bool:
    blob = " ".join(r.get("path", "") for r in s.get("http_requests", [])).lower()
    return any(n in blob for n in needles)


def tag(session: dict) -> list[str]:
    """Return ordered list of ATT&CK tactics observed in the session."""
    return [tactic for tactic, rule in RULES if rule(session)]
