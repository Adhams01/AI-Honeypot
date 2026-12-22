# Youssef — Platform, Integration & Delivery

**Owns:** `dashboard/`, `response/`, `gui.py`, `run_demo.py`, tests, report, slides, video, repo polish.
**Demo part:** the platform — dashboard, response engine, console, and ALL the deliverable documents.

Tasks: P1–P8 (see `AI_Honeypot_Workload_Plan.docx`). Most code is built; your remaining job is **verification + all the documentation/delivery work** — this is the biggest writing load of the four, don't leave it to the last night.

---

## 1. Verify platform + response (P1–P5)

```bash
cd ai_honeypot
python gui.py                    # console — tick services, Advanced ON, START, fire attacks
python run_demo.py demo          # scripted end-to-end demo
python full_test.py              # all 6 attacks → expect 6/6 correct verdicts
python -m pytest tests/ -q       # expect 19 passed
```

Check the response engine fires: after a brute-force attack the feed/actions should show `tarpit`, `ioc-export`, sometimes `block-rule` (Slowloris). In **core mode** (Advanced OFF) verdicts still record but no actions fire — that's by design.

## 2. Report final pass (P6) — start early

File: `AI_Honeypot_Technical_Report.docx` (regenerate via `Extracted/make_docs.py` if needed — it reads live numbers from `artifacts/metrics.json`).

- [ ] **Screenshots to insert:** GUI feed with verdicts · dashboard live feed · `data/quarantine/` folder · `metrics.json` output · confusion matrix figure · SHAP plot
- [ ] **Snort-vs-ML paragraph** — needs Maged's alert counts; skeleton: *"Signature detection (Snort) vs. behavioral ML on identical attack traffic: signatures catch known patterns deterministically; the classifier additionally flags low-and-slow and novel variants. On our captures: X alerts vs. Y sessions, disagreements analyzed."*
- [ ] **Wild results** — when Yassin's real-data eval lands, update §12
- [ ] **References** — verify all citations present
- [ ] **Numbers audit** — every metric in the report must match `artifacts/metrics.json`

## 3. Slides + rehearsal (P7)

File: `AI_Honeypot_Final_Presentation.pptx` (and the proposal deck if needed).

Per-member split — each person presents their component:

| Slide block | Presenter | Content |
|---|---|---|
| Problem + architecture | Adham | why honeypots, system diagram |
| Honeypot services | Adham | SSH/FTP/HTTP, fake shell, quarantine |
| Attack engineering | Maged | Kali tools, lab net, VPS wild arm, pcaps |
| ML pipeline | Yassin | features, models, SHAP, clustering, anomaly, ATT&CK, results |
| Platform + response | Youssef | dashboard, engine, console, report |
| Live demo | All | scripted run (see `00_START_HERE.md` Phase 4) |
| Results + limitations | Yassin/Youssef | metrics, wild eval, honest gaps |

**Two full rehearsals** — time them, practice handoffs.

## 4. Video + repo polish (P8)

- [ ] **Record demo video** (~5 min): launch console → tick services → Advanced ON → fire each attack → show verdicts → SSH shell + payload → dashboard → metrics. Backup for live-demo failure + report appendix.
- [ ] **`AGENTS.md`** at repo root — reproduction note:
  ```
  pip install -r requirements.txt
  python gui.py            # or: python run_demo.py demo
  ```
- [ ] **Repo cleanup** — delete `__pycache__/`, `data/logs/*` test runs (keep a sample), `data/tarpit.json`, `sessions_backup*`, temp repro scripts. Keep: code, `artifacts/model.joblib`, docs, `data/pcaps/`, notebooks.
- [ ] **Verify clean-clone path** — fresh `pip install` → `python gui.py` → START works.

## 5. How to demo your part (90 sec)

1. Dashboard: *"every session lands here live — label, confidence, SHAP explanation, ATT&CK tactic, and what the engine did about it."*
2. Response engine: *"verdicts aren't just labels — brute force gets tar-pitted, DoS gets rate-limited + a firewall block rule, everything exports IOCs."*
3. Console: the GUI itself — *"one click starts the whole lab; attack buttons fire the six scenarios."*
4. Close with the report/video: *"full methodology, evaluation, and honest limitations are in the report — here's the recorded run as backup."*

**Pre-demo checklist (yours to own):**
```bash
cd ai_honeypot
del data\tarpit.json     # CRITICAL — clears flagged IPs, prevents lag
```
