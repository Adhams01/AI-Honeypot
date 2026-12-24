# AI Honeypot

AI-powered honeypot with ML classification, live dashboard, and auto-response.

## Quick Start

```bash
cd ai_honeypot
python gui.py
```

Tick SSH, FTP, HTTP → Enable Advanced mode → START → open http://localhost:5000

## Features

- **Fake services:** SSH (2222), FTP (2121), HTTP (8080)
- **ML classification:** 9 attack types, 93% accuracy (Random Forest)
- **Live dashboard:** sessions, verdicts, SHAP explanations, ATT&CK tags
- **Auto-response:** tarpit, IOC export, rate-limiting
- **GUI console:** attack buttons, live feed, clear/reset

## Architecture

```
attacker → honeypot services → session logger → ML predictor → response engine → dashboard
```

## Project Structure

- `gui.py` — desktop console (launch this)
- `config.yaml` — settings
- `honeypot/` — SSH/FTP/HTTP servers
- `ml/` — features, train, predict
- `dashboard/` — Flask web UI
- `response/` — tarpit, blocklist, IOC
- `attacks/` — attack simulator (GUI buttons)
- `notebooks/` — ML analysis (EDA, classification, clustering)
- `tests/` — unit tests
- `artifacts/` — trained model, metrics, figures
- `data/` — logs, quarantine

## Training Data

`data/logs/sessions_backup.jsonl` — 2,534 labeled attack sessions used to train the ML model.

## Demo

1. `python gui.py`
2. Tick services, enable Advanced, press START
3. Click attack buttons (Recon, SSH brute, Dir scan, HTTP brute, FTP brute, Slowloris, Wave)
4. Watch verdicts appear in GUI feed and dashboard
5. Click 🧹 Clear to reset for next run

## Requirements

See `requirements.txt`. Install with: `pip install -r requirements.txt`
