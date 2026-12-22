# AI Honeypot — Team Execution Guide

**Goal:** demo-ready project + full marks. Work the phases in order — later phases depend on earlier ones.

Project root: `Computer Security Project\ai_honeypot\`
Team guide folder: `Computer Security Project\TEAM_GUIDE\`

---

## Phase 0 — Foundation (Adham first, ~1 session)

Adham gets the honeypot running. **Nothing else can be tested until this is done.**

- [ ] Adham: services up (SSH :2222, FTP :2121, HTTP :8080), pytest green → see `ADHAM.md`
- [ ] Everyone: clone/pull the repo, `pip install -r requirements.txt`, verify `python run_demo.py status` works

**Gate:** `python run_demo.py status` shows session/log counts without errors.

---

## Phase 1 — Parallel work (everyone, ~2–3 sessions)

Once Phase 0 gate passes, all four work in parallel:

| Member | Guide | Produces |
|---|---|---|
| Adham | `ADHAM.md` | Hardening, edge cases, tests (A8) |
| Maged | `MAGED.md` §1–3 | Kali attacks on lab net → `data/logs/` + pcaps |
| Yassin | `YASSIN.md` | ML pipeline verified on real attack logs |
| Youssef | `YOUSSEF.md` §1–2 | Dashboard/engine/GUI verified live |

**Gate:** `python full_test.py` → 6/6 attacks classified correctly.

---

## Phase 2 — Wild arm (OPTIONAL — skip unless someone wants a paid VPS)

The project is complete without this — the report documents simulated wild data honestly.
If the team opts in, Maged deploys per `ai_honeypot/deploy/VPS_WILD.md` and it needs ~48h.

- [ ] OPTIONAL Maged: deploy VPS → collect → `data/wild/` → destroy VPS
- [ ] Maged (required): Kali attacks + pcaps + Snort → `MAGED.md` §1–3, §5
- [ ] Yassin: wild-vs-lab eval on `data/wild/` (simulated set already in repo)

**Gate:** VPS live and logging; pcaps captured; Snort alerts exported.

---

## Phase 3 — Integration & results (everyone, ~2 sessions)

- [ ] Maged: VPS window ends → pull logs → `data/wild/`, destroy VPS (safety checklist in `VPS_WILD.md`)
- [ ] Yassin: run wild-vs-lab eval on REAL data → update report §12 numbers → `YASSIN.md` §4
- [ ] Youssef: report final pass — screenshots, Snort-vs-ML paragraph, references → `YOUSSEF.md` §3
- [ ] Youssef: slides per-member split + 2 rehearsals → `YOUSSEF.md` §4
- [ ] Youssef: record demo video + `AGENTS.md` + repo cleanup → `YOUSSEF.md` §5

**Gate:** report numbers == `artifacts/metrics.json`; video recorded; repo clean.

---

## Phase 4 — Demo day

Pre-flight (5 min before):

```bash
cd ai_honeypot
del data\tarpit.json          # clear flagged IPs — avoids demo lag
python -m pytest tests/ -q    # optional confidence check
```

1. Launch **AI Honeypot Console** → tick all 3 services → Advanced ON → START
2. Open `http://localhost:5000` in a browser tab
3. Have PowerShell ready: `ssh -p 2222 admin@127.0.0.1`
4. Demo order (each member presents their part):
   - **Adham** — services + SSH shell + payload quarantine
   - **Maged** — attack buttons / Kali story + Snort-vs-ML result
   - **Yassin** — verdicts, confidence, SHAP reasons, ATT&CK tags, ablation
   - **Youssef** — dashboard, response actions, report/video
5. If live demo fails → play the recorded video, keep talking

**Fallback:** `python run_demo.py demo` runs the whole demo scripted.

---

## If a phase slips

- VPS window missed → report already supports simulated wild fallback (honest limitation)
- Kali VM broken → GUI attack buttons cover all 6 classes; note it in report
- LLM shell off → canned fallback is the default; mention Ollama path as stretch
