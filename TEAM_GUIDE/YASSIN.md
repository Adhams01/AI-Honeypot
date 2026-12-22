# Yassin Sameh — Machine Learning Engineer

**Owns:** `ai_honeypot/ml/` — features, training, clustering, anomaly, ATT&CK, wild eval, model export.
**Demo part:** the ML story — verdicts, confidence, SHAP explanations, ATT&CK tags, ablation.

Tasks: Y1–Y8 (see `AI_Honeypot_Workload_Plan.docx`). Most are built; your remaining job is **verification + the real-wild-data eval + explaining it**.

---

## 1. Verify the pipeline end-to-end

```bash
cd ai_honeypot
python -m ml.train            # retrains; expect macro-F1 ~0.93, 9 classes
python -m ml.predict --help   # check the live predictor CLI
python -m pytest tests/ -q    # expect 19 passed
```

Current model facts (from `artifacts/metrics.json`):
- **9 classes:** benign, brute_force_ftp, brute_force_http, brute_force_ssh, dos_attempt, human_intruder, malware_delivery, recon, web_recon
- **Best model:** RandomForest, macro-F1 0.9304, accuracy 0.9296
- **Ablation:** without keystroke features → macro-F1 0.9292 (delta +0.0012 — small on synthetic data, honest finding)

## 2. notebooks (report figures)

Run in order — each writes figures used by the report:

```bash
jupyter notebook ml/notebooks/01_eda.ipynb
jupyter notebook ml/notebooks/02_classification.ipynb
jupyter notebook ml/notebooks/03_clustering.ipynb
jupyter notebook ml/notebooks/04_anomaly.ipynb
jupyter notebook ml/notebooks/05_attck_wild.ipynb
```\n
## 3. Prove it's a real model (doctor-proof test)

```bash
python -c "from ml.predict import Predictor; p=Predictor('artifacts/model.joblib'); print(p.predict({'service':'ssh','duration_s':30,'credentials':[{'user':'root','pass':'x'}]*40,'commands':[{'cmd':'ls'}]}))"
```

A session it has never seen → still predicts `brute_force_ssh` + SHAP reasons. **This is your "it's not hardcoded" proof — practice it.**

## 4. When Maged's VPS data arrives (the A+ moment)

```bash
# copy pulled wild sessions into place, then:
python -m ml.train --wild data/wild/sessions.jsonl
```

Then update `notebooks/05_attck_wild.ipynb` + report §12 with REAL numbers:
- How many sessions, unique IPs, top ATT&CK tactics seen in the wild
- Lab-model accuracy on real attacker traffic (expect lower than 0.93 — that's the honest, interesting result)
- Which wild sessions confused the model → future-work material

**If VPS fails:** simulated wild fallback already in report — keep numbers honest either way.

## 5. Know your pipeline cold

| File | One-liner |
|---|---|
| `ml/features.py` | JSONL → ~35 features in 6 groups (volume, credentials, commands, timing, keystroke dynamics, requests) |
| `ml/train.py` | RF vs GBM, stratified CV, per-class F1, SHAP, clustering, IsolationForest, ATT&CK, ablation, wild eval → `artifacts/model.joblib` + `metrics.json` |
| `ml/predict.py` | live predictor: session dict → label + confidence + SHAP reasons (+ permutation fallback for GBM) |
| `ml/schema.py` | session JSON schema shared with Adham's logger |

## 6. How to demo your part (90 sec)

1. *"Every session becomes ~35 features — credential counts, command diversity, keystroke flight-times, request rates."*
2. Fire a GUI attack → show verdict + confidence in the feed: *"42–68% confidence is correct — our classes intentionally overlap; low-and-slow attacks genuinely look human-ish."*
3. Open dashboard → show SHAP reasons + ATT&CK tag on a row.
4. Show `metrics.json`: macro-F1 0.9304, confusion matrix, ablation delta.
5. Wild data (if collected): *"on real internet attackers the model scored X — here's what it got wrong and why that matters."*

**Key phrases:** "interpretable, not a black box" (SHAP) · "attacker profiling via clustering" · "anomaly detection catches the class we never trained on" (malware_delivery held out).
