# AI-Powered Honeypot in a Virtual Network

> C-CS442 · Dr. Ibrahim Gomaa · EUI — Fall 2026
> Team: Adham Sobhy · Mohamed Maged · Yassin Sameh

A low-interaction honeypot whose fake services are powered by a local LLM
(Ollama, with canned fallback), attacked inside a VirtualBox virtual network,
analyzed by machine learning (classification + clustering + anomaly detection
+ SHAP + MITRE ATT&CK tags), and answered by an automated self-defending
response engine (tar-pit, block rules, IOC export). A simulated "wild" traffic
set is used to test generalization beyond the labeled lab attacks.

## Quick start (Windows dev host)

```bash
pip install -r requirements.txt

# Option A — desktop app (recommended for demos)
python gui.py               # or double-click "AI Honeypot Console" on Desktop

# Option B — CLI
python run_demo.py prep     # generate 2,500 labeled + 800 wild sessions, train ML
python run_demo.py demo     # start honeypot+dashboard+response, replay live attacks
python run_demo.py up       # services only (for manual/Kali attacks)
python run_demo.py status   # counts of sessions/IOCs/block rules
python full_test.py         # full-stack smoke test: all services + all attacks
```

### Tests, notebooks & evidence (optional dev extras)

```bash
pip install -r requirements-dev.txt
python -m pytest tests/ -q          # 19 unit + regression tests
python notebooks/run_notebooks.py   # execute the 5 analysis notebooks with outputs
python attacks/make_pcaps.py        # rebuild reference packet captures (scapy)
```

- `schema.md` — the session-log contract shared by honeypot / ML / dashboard.
- `notebooks/` — EDA, classification, clustering, anomaly, ATT&CK + wild analysis.
- `data/pcaps/` — reconstructed reference captures (see its README for disclosure).
- `snort/` — signature rules per attack class (signature-vs-ML comparison arm).
- `deploy/VPS_WILD.md` — runbook for the 48h real-internet ("wild") collection.

### AI Honeypot Console (gui.py)

Dark desktop app — the simplest way to run the project:

- Tick **SSH / FTP / HTTP** honeypots independently (any combination)
- **Core mode** (default): honeypot + live ML verdicts in the feed
- **Advanced mode** (one switch): adds web dashboard + auto-response
  (tar-pit, block rules, IOCs)
- One-click **attack buttons** (recon probe, dir-bust, HTTP brute force,
  Slowloris DoS, full wave) — no Kali needed for a quick demo
- **Live session feed**: service, source IP, captured creds, commands,
  payload flags, and the verdict inline

Dashboard: http://localhost:5000 — live feed with label, confidence, ATT&CK
tag, SHAP reasons, and response actions.

Ports on the dev host: SSH 2222 · FTP 2121 · HTTP 8080 · Dashboard 5000
(remap to 22/21/80 inside the lab VM).

## Architecture

```
ATTACKERS (Kali / simulated wild) → AI HONEYPOT (fake SSH/FTP/HTTP + LLM shell)
                     → JSONL session logs
                     → ML BRAIN (RF/GBM + SHAP, KMeans/DBSCAN, IsolationForest, ATT&CK)
                     → RESPONSE (tar-pit, block rules, IOCs, dashboard alerts)
```

- `honeypot/` — services, session schema/logger, VFS, LLM shell, quarantine
- `attacks/` — Kali attack guide + runnable tools + labeled-session simulator + pcap builder
- `ml/` — feature extractor (36 features), train, predict, ATT&CK tagging
- `response/` — verdict→action engine, blocklist/IOC writers, tarpit policy
- `dashboard/` — live SOC-style UI
- `data/` — sessions.jsonl, wild set, quarantine, blocklist, IOCs, reference pcaps
- `artifacts/` — model.joblib, metrics.json, plots
- `tests/` — unit + regression suite · `notebooks/` — executed analysis

## Course mapping (Lectures 1–4, Labs 0–4)

| Piece | Lecture/Lab |
|---|---|
| Honeypot as deception countermeasure; audit trail (JSONL) | L1 |
| Brute-force capture; keystroke rhythm = dynamic biometrics | L2 |
| msfvenom payload capture, quarantine, sandboxed VM | L3, Lab 4 |
| Slowloris/SYN sessions; rate-limit response | L4 |
| Same VirtualBox internal-net topology | Lab 0 |
| nmap/gobuster/Burp/Hydra/Wireshark tooling | Labs 1–2, 4 |

### Room to grow with upcoming lectures (course syllabus)

- **Risk Management / Planning** → risk register section in report
- **Audit trails** → logger + IOC/action logs already structured for it
- **Firewalls & VPN** → blocklist rules are real firewall-rule exports
- **IDS/IPS** → ML classifier = IDS, response engine = IPS — demo both
- **Incident response** → response_actions.jsonl + report workflow

## LLM shell

Needs [Ollama](https://ollama.com) + `ollama pull qwen2.5:3b`. If it's offline,
the honeypot falls back to canned responses — nothing else depends on it.
Set `llm.enabled: false` in `config.yaml` to disable entirely.

## Roles (workload plan)

Adham → `honeypot/` + integration · Maged → `attacks/` + datasets ·
Yassin Sameh → `ml/` · `dashboard/` + `response/` + docs → shared across the team.

## Submission deliverables

| File | What it is |
|---|---|
| `AI_Honeypot_Technical_Report.docx` | full technical report (results, evaluation, limitations) |
| `AI_Honeypot_Final_Presentation.pptx` | 21-slide final defense deck |
| `AI_Honeypot_Workload_Plan.docx` | role split + executed timeline |
| `Project_Proposal_FILLED.pdf` | the official course proposal form |
| this folder | the running implementation + data + artifacts + tests |

The `.docx`/`.pptx` are regenerated from `Extracted/make_docs.py` and
`Extracted/make_proposal.py`, which read `artifacts/metrics.json` live so the
numbers in the documents always match the trained model.

## Honesty note

The labeled dataset and the "wild" set are **simulated** (generated by
`attacks/simulator.py` with intentional class overlap), not captured from the
public internet. The packet captures in `data/pcaps/` are **reconstructed**
reference exchanges, not live wire captures. The authoritative evidence of
attacker behavior is the session log produced by the running honeypot and the
live attack replay. Results are reported with per-class F1 and a limitations
section rather than as perfect scores.
