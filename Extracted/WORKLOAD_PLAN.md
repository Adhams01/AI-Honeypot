# AI-Powered Honeypot — Detailed Workload Plan

**Course:** C-CS442 — Introduction to Computer Security (Dr. Ibrahim Gomaa)
**Team:** Adham Sobhy · Maged · Yassin · [4th member — TBD]
**Duration:** ~6 weeks · **Rule:** every task has a *definition of done* (DoD). A task is only done when its artifact works and is in the repo.

---

## Team structure at a glance

| Member | Role | % of project |
|---|---|---|
| Adham | Honeypot Developer — builds the decoy services + logging | 25% |
| Maged | Network & Attack Engineer — builds the virtual net + generates the dataset | 25% |
| Yassin | ML Engineer — features, classification, clustering, anomaly detection | 25% |
| Member 4 (TBD) | Platform & Docs Lead — dashboard, integration, report, slides | 25% |

> Workload is equal by design: each person owns one stage of the pipeline end-to-end, plus a share of the cross-cutting work (dataset review, demo rehearsals, report sections). If member 4 is never assigned, their duties split between Adham (dashboard back-end) and Yassin (report), already sized to fit.

---

## MEMBER 1 — ADHAM: Honeypot Development

**Goal: a working multi-service honeypot that logs rich, structured data.**

| # | Task | Details | DoD |
|---|---|---|---|
| A1 | Repo & skeleton | Git repo, folder layout (`honeypot/`, `attacks/`, `ml/`, `dashboard/`, `data/`), config file (ports, banners, log path), `requirements.txt` | Teammates can clone & run |
| A2 | Session logger | JSONL logger — one record/session: src IP/port, timestamps, protocol, credentials, all input, replies sent. Schema agreed with Yassin (week 1!) | Sample session produces valid JSON |
| A3 | Fake SSH service | `paramiko` server: OpenSSH banner, password auth always "fails plausibly" (or accepts after N tries → drops into fake shell), restricted shell with ~15 canned commands (`ls`, `cat`, `uname`, `id`, `wget`, `curl` → logged not executed), virtual filesystem tree | Hydra & manual ssh can attack it; every keystroke logged |
| A4 | Fake FTP service | Port 21: `USER`/`PASS`, `LIST` fake dir, `RETR`/`STOR` captured | Hydra FTP mode + `ftp` client work |
| A5 | Fake HTTP login | Flask page mimicking a CMS/admin login; logs every POST (user/pass/UA/path), serves 404s for unmapped paths (catches dir-busting) | Burp Intruder attack visible in logs |
| A6 | Slowloris trap | HTTP service tolerates slow partial requests + logs connection-holding behavior | Slowloris script produces identifiable session |
| A7 | Emulation polish | Realistic banners, delays, error messages (goal: attacker can't instantly tell it's fake) | Maged approves "looks real" checklist |
| A8 | Unit tests | pytest for logger + each service | `pytest` green in CI/local |

**Shared duties:** attacks his own honeypot during dev; pairs with Maged on "does this look real"; owns report section "Honeypot Design"; lead role in live demo.

---

## MEMBER 2 — MAGED: Virtual Network & Attack Engineering

**Goal: the lab network runs, and it generates the labeled dataset.**

| # | Task | Details | DoD |
|---|---|---|---|
| M1 | Network topology | VirtualBox internal network "lab" (extends Lab 0): Kali .10, honeypot VM .20; static IPs, connectivity matrix | Both VMs ping; services reachable |
| M2 | Recon scripts | `nmap -sV/-sS`, masscan, gobuster/dirb runs against honeypot | `recon` + `web_recon` sessions logged |
| M3 | Brute-force scripts | Hydra (SSH+FTP, rockyou.txt subset), Burp Intruder / python-requests HTTP fuzzer | `brute_force_*` sessions logged |
| M4 | Malware delivery | msfvenom payloads (Lab 4), delivered via `wget`/`curl`/upload in honeypot sessions; VirusTotal screenshot optional | `malware_delivery` sessions logged |
| M5 | DoS scenarios | Slowloris script, `hping3` SYN flood (short, controlled bursts) | `dos_attempt` sessions logged |
| M6 | Human & benign traffic | Interactive manual exploration sessions; benign scripted logins | `human_intruder` + `benign` labels |
| M7 | Dataset orchestration | Run each scenario ~300–800× with variation (wordlists, timing, IPs via spoofed addrs or second VM); sanity-check labels | ≥2,000 labeled sessions in `data/` |
| M8 | Evidence archive | Wireshark pcaps per scenario + screenshots for report | `data/pcaps/` organized |

**Shared duties:** gives Adham realism feedback; owns report section "Methodology: attack generation"; co-leads live demo (he launches the attacks).

---

## MEMBER 3 — YASSIN: Machine Learning

**Goal: sessions in → attack type + attacker profile out.**

| # | Task | Details | DoD |
|---|---|---|---|
| Y1 | Log schema | Define JSON schema with Adham in week 1 — decide fields needed for features before logging exists | `schema.md` + validator |
| Y2 | Feature extractor | `features.py`: JSONL → pandas DataFrame (~30 features: timing stats, credential metrics, command fingerprints, network rates, content signals) | DataFrame reproducible from raw logs |
| Y3 | EDA notebook | Class balance, feature distributions, correlation — early sanity check | `01_eda.ipynb` |
| Y4 | Classifier | RandomForest + GradientBoosting, stratified CV, hyperparameter tuning, per-class F1, confusion matrix, feature importance | Macro-F1 ≥ 0.85 target; `02_classification.ipynb` |
| Y5 | Clustering | K-Means/DBSCAN on unlabeled view; interpret clusters = attacker profiles (bot/script/human); silhouette score | `03_clustering.ipynb` + written interpretation |
| Y6 | Anomaly detection | Isolation Forest trained on "known" attacks; test on held-out novel attack; precision@k | `04_anomaly.ipynb` |
| Y7 | Model export | `joblib` pipeline saved + inference function `predict(session_json) -> label` | Dashboard can import it |
| Y8 | Stretch (time permitting) | Command-sequence NLP (TF-IDF/bigrams → intent: persistence/exfil); typing-rhythm features for human sessions | Bonus slide material |

**Shared duties:** reviews dataset quality weekly with Maged (bad labels kill models); owns report sections "Feature Engineering" + "ML Results".

---

## MEMBER 4 — [TBD]: Platform, Integration & Documentation

**Goal: everything glued together, demonstrable, and well-written.**

| # | Task | Details | DoD |
|---|---|---|---|
| P1 | Dashboard | Flask app: live session feed (tail logs), per-session feature view, predicted label (calls Yassin's model), alert panel, charts (Chart.js) | Live attack → labeled row appears <5s |
| P2 | Integration | Wire honeypot → feature extractor → model → dashboard end-to-end; config so one command starts everything | `run_demo.sh`/`.bat` works on clean clone |
| P3 | Demo script | Step-by-step rehearsed demo: launch attack from Kali → dashboard classifies → show cluster profile | Demo runs in <10 min, no manual steps |
| P4 | Testing | End-to-end tests, edge cases (empty sessions, malformed input, concurrent connections) | Bug list → all closed |
| P5 | Final report | 10–15 pages: intro, related work, architecture, methodology, ML results, lecture mapping, conclusion | Report compiles; each member reviews own section |
| P6 | Final slides | Presentation deck (beyond this proposal: results, screenshots, demo frames) | Rehearsed once with whole team |
| P7 | Repo quality | README with screenshots, setup guide so the doctor can reproduce, LICENSE, clean history | Outsider can set up in <30 min |
| P8 | Video backup | Screen-recorded demo (fallback if live demo fails in class) | 3–5 min mp4 in repo |

**Shared duties:** weekly integration check with each member; owns report sections "System Architecture" + "Evaluation"; runs demo-day logistics.

---

## Cross-cutting responsibilities (everyone)

- **Dataset review** — all 4 spot-check ~50 labeled sessions each before ML training starts
- **Lecture mapping** — each member writes the slide/report bullet connecting their component to lecture content (Adham→L2/L3, Maged→L1/L4+labs, Yassin→detection concepts, M4→L1 countermeasures)
- **Weekly sync** — 30 min, each person shows a *working artifact*, not promises
- **Demo rehearsals** — 2 full run-throughs before presentation

---

## Week-by-week milestones

| Week | Adham | Maged | Yassin | Member 4 |
|---|---|---|---|---|
| **1** | A1, A2, A3 start | M1 network up | Y1 schema w/ Adham | P1 dashboard skeleton |
| **2** | A3–A5 done | M2–M3 scripts | Y2 extractor on sample logs | P2 partial integration |
| **3** | A6–A7, A8 | M4–M6, M7 dataset run 1 | Y3 EDA, Y4 baseline | P1 dashboard v1 |
| **4** | Bug fixes from ML feedback | M7 dataset final (≥2k) | Y4 tuned, Y5 clustering | P4 testing begins |
| **5** | Freeze services | M8 pcap archive | Y6 anomaly, Y7 export | P3 demo + P5/P6 drafts |
| **6** | Demo rehearsal | Demo rehearsal | Y8 stretch if ahead | Final report/slides/video |

---

## Definition of project success

1. Live demo: attack launched from Kali → honeypot logs it → dashboard shows correct label in real time
2. Classifier macro-F1 ≥ 0.85 on held-out sessions
3. Clustering yields interpretable attacker profiles
4. Every lecture (1–4) and lab (0–4) is referenced in the final report
5. Clean repo the doctor can reproduce
