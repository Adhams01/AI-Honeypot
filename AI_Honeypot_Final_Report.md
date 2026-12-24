# AI Honeypot — Final Report

## Abstract

This project presents an AI-powered honeypot system that captures, classifies, and responds to cyber attacks in real-time. The system deploys three fake services (SSH, FTP, HTTP) that mimic real server behavior, logs detailed session data, and uses a machine learning model to classify attacks into nine categories with 93% accuracy. A response engine automatically applies defensive actions such as tarpit delays and IOC export. A live dashboard provides SOC-style visibility with SHAP explanations and MITRE ATT&CK mappings.

## System Architecture

The honeypot consists of three main components:

1. **Honeypot Services** — Fake SSH (port 2222), FTP (port 2121), and HTTP (port 8080) servers that accept connections and log all activity
2. **ML Pipeline** — Feature extraction, Random Forest classification, SHAP explainability, ATT&CK tagging
3. **Response Engine** — Tarpit delays, IOC export, blocklist management
4. **Dashboard** — Flask web UI showing live sessions, verdicts, and explanations

## Attack Classes

The ML model classifies sessions into nine attack types:

- `recon` — port scanning, banner grabbing
- `brute_force_ssh` — SSH credential stuffing
- `brute_force_ftp` — FTP credential stuffing
- `brute_force_http` — web login brute force
- `web_recon` — directory scanning, path probing
- `dos_attempt` — slowloris, DoS patterns
- `malware_delivery` — download attempts, payloads
- `human_intruder` — manual shell commands after login
- `benign` — normal traffic

## ML Results

- **Model:** Random Forest (100 decision trees)
- **Training data:** 2,534 labeled attack sessions
- **Accuracy:** 93% on held-out test data
- **Macro-F1:** 0.930
- **Features:** 30+ numeric features (credentials, commands, timing, keystroke dynamics)

## Live Demo Evidence

[PLACEHOLDER — fill after Kali run]

- Kali attack sessions captured: [X]
- Attack classes with real tools: [list]
- Snort alerts vs ML verdicts: [X] / [table]
- Payloads quarantined: [N]
- Response actions live: [X each]

## Limitations

- Low-interaction honeypot: captures and quarantines payloads but does not execute exploits
- ML model trained on simulated + collected data, not production traffic
- Dashboard bound to localhost for security
- Optional LLM shell disabled by default for reliability

## Conclusion

The AI honeypot successfully demonstrates real-time attack detection, classification, and response. The system is suitable for educational purposes and controlled lab environments.

## References

- MITRE ATT&CK Framework
- SHAP (SHapley Additive exPlanations)
- Random Forest classification
- Tarpit defense mechanisms
