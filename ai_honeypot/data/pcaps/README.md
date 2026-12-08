# Reference packet captures

These `.pcap` files are **synthetic reconstructions**, not live wire captures.

The development host has no packet-capture driver (npcap / WinPcap), so the
honeypot's real socket traffic cannot be sniffed to disk. Instead,
`attacks/make_pcaps.py` rebuilds plausible TCP / HTTP / SSH-banner exchanges
with **scapy** from the same attack behavior the honeypot logs, using the lab
topology:

| Role | Address |
|------|---------|
| Attacker (Kali VM) | `192.168.56.10` |
| Honeypot (Ubuntu VM) | `192.168.56.20` |

Each capture is a faithful illustration of one attack class — correct TCP
handshake / sequence / acknowledgement numbers, realistic banners and HTTP
requests — but the bytes were generated, not observed on a wire.

| File | Class | What it shows |
|------|-------|---------------|
| `recon.pcap` | recon | SSH + FTP banner grabs, HTTP `/` and `/server-status` probes |
| `brute_force_ssh.pcap` | brute_force_ssh | 12 short SSH connections; post-banner auth is encrypted (opaque payload) |
| `brute_force_http.pcap` | brute_force_http | 16 `POST /login` attempts with credential bodies |
| `web_recon.pcap` | web_recon | dir-busting GETs (`/admin`, `/.env`, `/.git/config`, …) → 404/403 |
| `dos_slowloris.pcap` | dos_attempt | 20 connections holding partial HTTP headers open |

## Regenerate

```bash
python attacks/make_pcaps.py
```

## Honesty note

For a graded submission these are labeled **reference / reconstructed**
captures. The authoritative evidence of attacker behavior is the session log
(`data/logs/sessions.jsonl`), which is produced by the running honeypot and
the live attack replay. If a capture driver is available on the deployment
VM, real pcaps can be recorded there with `tcpdump`/Wireshark and dropped in
this folder to replace the reconstructions.