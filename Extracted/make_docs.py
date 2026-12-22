"""Generate the FINAL Technical Report + Workload Plan Word documents.

Reads the live training results from ai_honeypot/artifacts/metrics.json and the
dataset itself, so re-running this script always reflects the current numbers.
Run:  python Extracted/make_docs.py
"""
import json
import os
from collections import Counter

from docx import Document
from docx.shared import Pt, Inches, RGBColor
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.oxml.ns import qn
from docx.oxml import OxmlElement

ROOT = r"C:\Users\Adham Sobhy\Downloads\Computer Security Project"
HP = os.path.join(ROOT, "ai_honeypot")
ART = os.path.join(HP, "artifacts")

NAVY = RGBColor(0x1B, 0x2A, 0x4A)
ACCENT = RGBColor(0xB4, 0x5F, 0x06)

# ---- pull live results -------------------------------------------------------
with open(os.path.join(ART, "metrics.json"), encoding="utf-8") as f:
    M = json.load(f)

labels, services = Counter(), Counter()
with open(os.path.join(HP, "data", "logs", "sessions.jsonl"), encoding="utf-8") as f:
    for ln in f:
        if ln.strip():
            d = json.loads(ln)
            labels[d.get("label")] += 1
            services[d.get("service")] += 1
N_LAB = sum(labels.values())
with open(os.path.join(HP, "data", "wild", "sessions.jsonl"), encoding="utf-8") as f:
    N_WILD = sum(1 for ln in f if ln.strip())

PC = M["per_class_f1"]
CL = M["clustering"]
AN = M["anomaly"]
WE = M["wild_eval"]


def base_doc():
    doc = Document()
    st = doc.styles["Normal"]
    st.font.name = "Calibri"
    st.font.size = Pt(11)
    st.paragraph_format.space_after = Pt(6)
    st.paragraph_format.line_spacing = 1.15
    for h, sz in [("Heading 1", 16), ("Heading 2", 13), ("Heading 3", 12)]:
        s = doc.styles[h]
        s.font.name = "Calibri"
        s.font.size = Pt(sz)
        s.font.color.rgb = NAVY
        s.font.bold = True
    return doc


def title_page(doc, title_lines, subtitle, extra):
    for _ in range(4):
        doc.add_paragraph()
    p = doc.add_paragraph(); p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    r = p.add_run("C-CS442 — Introduction to Computer Security")
    r.font.size = Pt(13); r.font.color.rgb = ACCENT; r.font.bold = True
    p = doc.add_paragraph(); p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    r = p.add_run("Fall 2026  ·  Egypt University of Informatics (EUI)")
    r.font.size = Pt(11); r.font.color.rgb = NAVY
    doc.add_paragraph()
    for i, line in enumerate(title_lines):
        p = doc.add_paragraph(); p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        r = p.add_run(line)
        r.font.size = Pt(30 if i == 0 else 26); r.font.bold = True; r.font.color.rgb = NAVY
    p = doc.add_paragraph(); p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    r = p.add_run(subtitle)
    r.font.size = Pt(14); r.font.italic = True; r.font.color.rgb = ACCENT
    for _ in range(3):
        doc.add_paragraph()
    for line, bold in extra:
        p = doc.add_paragraph(); p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        r = p.add_run(line); r.font.size = Pt(12); r.font.bold = bold
    doc.add_page_break()


def para(doc, text, bold=False, italic=False, size=None, align=None, space_after=None):
    p = doc.add_paragraph()
    if align:
        p.alignment = align
    r = p.add_run(text)
    r.font.bold = bold; r.font.italic = italic
    if size:
        r.font.size = Pt(size)
    if space_after is not None:
        p.paragraph_format.space_after = Pt(space_after)
    return p


def bullets(doc, items, style="List Bullet"):
    for it in items:
        if isinstance(it, tuple):
            text, lvl = it
            doc.add_paragraph(text, style=style + (" 2" if lvl else ""))
        else:
            doc.add_paragraph(it, style=style)


def shade(cell, hexcolor):
    tcPr = cell._tc.get_or_add_tcPr()
    shd = OxmlElement("w:shd")
    shd.set(qn("w:val"), "clear"); shd.set(qn("w:fill"), hexcolor)
    tcPr.append(shd)


def table(doc, data, widths=None, header=True, fsize=10):
    t = doc.add_table(rows=len(data), cols=len(data[0]))
    t.style = "Table Grid"; t.alignment = WD_TABLE_ALIGNMENT.CENTER
    for r, row in enumerate(data):
        for c, val in enumerate(row):
            cell = t.cell(r, c); cell.text = ""
            p = cell.paragraphs[0]; run = p.add_run(str(val))
            run.font.size = Pt(fsize); run.font.name = "Calibri"
            if r == 0 and header:
                run.font.bold = True; run.font.color.rgb = RGBColor(0xFF, 0xFF, 0xFF)
                shade(cell, "1B2A4A")
            elif r % 2 == 0:
                shade(cell, "F2F5FA")
            if widths:
                cell.width = Inches(widths[c])
    doc.add_paragraph()
    return t


def figure(doc, filename, width=5.8, caption=None):
    path = os.path.join(ART, filename)
    if os.path.exists(path):
        doc.add_picture(path, width=Inches(width))
        doc.paragraphs[-1].alignment = WD_ALIGN_PARAGRAPH.CENTER
        if caption:
            para(doc, caption, italic=True, size=9, align=WD_ALIGN_PARAGRAPH.CENTER)


TEAM = "Adham Sobhy   ·   Mohamed Maged   ·   Yassin Sameh   ·   Youssef"

# =================================================================
# DOCUMENT 1: FINAL TECHNICAL REPORT
# =================================================================
doc = base_doc()
title_page(
    doc,
    ["AI-Powered Honeypot", "in a Virtual Network"],
    "Technical Report — Final Submission",
    [(TEAM, True),
     ("Instructor: Dr. Ibrahim Gomaa", False),
     ("Teaching Assistant: Eng. Abdurahman Mohamed", False),
     ("December 2026", False)],
)

doc.add_heading("Abstract", 1)
para(doc, "We present the design, implementation and evaluation of an AI-powered, self-defending "
          "honeypot deployed inside an isolated virtual network. A low-interaction honeypot emulating "
          "SSH, FTP and HTTP login services is driven by a local large language model (Ollama, "
          "qwen2.5:3b) that generates session-consistent shell responses, with a canned-response "
          "fallback so logging never depends on the model. Every interaction — including "
          "inter-keystroke timing — is recorded as a structured JSONL session. From "
          f"{N_LAB:,} labeled sessions across eight attack scenarios we engineer ~36 behavioral "
          "features and train a Random Forest / Gradient Boosting classifier, K-Means and DBSCAN "
          "attacker-profile clustering, an Isolation Forest anomaly detector, SHAP explanations and "
          "rule-based MITRE ATT&CK tagging. An automated response engine closes the "
          "prevent→detect→respond loop with tar-pit delays, rate-limiting, block-rule generation and "
          "IOC export, surfaced through a live Flask dashboard and a desktop console. On a stratified "
          f"held-out split the classifier reaches {M['test_accuracy']:.1%} accuracy and "
          f"{M['test_f1_macro']:.3f} macro-F1 across {len(PC)} attack classes (5-fold CV "
          f"{M['candidates']['random_forest']['cv_f1_macro_mean']:.3f}), "
          "exceeding the 0.85 target. We also measure lab→wild generalization on a simulated "
          "internet-style traffic set. All training data is synthetic and the 'wild' set is a "
          "realistic simulation, not a live-VPS capture; these limitations are stated explicitly in "
          "Section 12. The project applies Lectures 1–4 end-to-end and extends Labs 0–4.")

doc.add_heading("1. Introduction and Motivation", 1)
para(doc, "Internet-facing systems are under constant automated attack: port scans, brute-force login "
          "attempts, vulnerability probing and malware delivery. As Lecture 1 explains, an attacker "
          "needs to find only a single weakness while the defender must close them all. One of the "
          "few ways to observe attackers safely is a honeypot — a decoy system with no legitimate "
          "users, meaning every connection it receives is hostile by definition.")
para(doc, "A basic honeypot has two weaknesses. First, raw logs are voluminous and unstructured; "
          "thousands of sessions cannot be triaged by hand. Second, a static fake system is quickly "
          "fingerprinted: canned responses that ignore session context reveal the decoy within a few "
          "commands, ending the attacker's engagement — and the data collection.")
para(doc, "This project addresses both with AI. A local LLM plays the compromised machine, producing "
          "context-aware shell responses that keep attackers engaged longer and yield richer "
          "behavioral data. Machine learning turns the captured sessions into intelligence, and an "
          "automated response engine acts on it. Everything runs on the VirtualBox internal-network "
          "topology built in Lab 0, uses the attack tools taught in Labs 1, 2 and 4, and demonstrates "
          "concepts from every lecture.")

doc.add_heading("2. Problem Statement and Objectives", 1)
para(doc, "Problem: attackers interact with a target in structured but unlabeled ways, and static "
          "decoys capture only shallow data. A defender needs (a) a convincing trap that records deep "
          "behavior, (b) automated interpretation of recordings at scale, and (c) a way to act on "
          "what is learned — the prevent→detect→respond cycle of Lecture 1.")
para(doc, "Objectives and final status:", bold=True)
table(doc, [
    ["Objective", "Status"],
    ["Low-interaction SSH/FTP/HTTP honeypot with LLM-adaptive shell + keystroke capture", "Delivered"],
    ["VirtualBox internal-network topology (Kali attacker + honeypot)", "Delivered (Lab 0)"],
    [f"Labeled dataset ≥ 2,000 sessions across 8 scenarios + a wild set", f"Delivered ({N_LAB:,} + {N_WILD})"],
    ["Per-session behavioral features incl. keystroke dwell/flight statistics", "Delivered (~36)"],
    ["Classifier + clustering + anomaly detector, SHAP and ATT&CK tagging", "Delivered"],
    ["Response engine: tar-pit, rate-limit, block rules, IOC export", "Delivered"],
    ["Live dashboard, desktop console, reproducible repo and report", "Delivered"],
    ["Lab→wild generalization study", "Delivered (simulated wild)"],
    ["Public-VPS capture of real internet attackers", "Not done — simulated instead (see §12)"],
], widths=[5.0, 2.5])

doc.add_heading("3. Background and Related Work", 1)
para(doc, "Honeypots are a well-established deception countermeasure: a resource whose value lies in "
          "being probed or compromised. Low-interaction honeypots emulate only the exposed service "
          "surface, trading realism for safety. Real-world systems such as Cowrie demonstrate the "
          "value of full session transcripts; our design follows the same model but is implemented "
          "from scratch in Python for full control of the logged data.")
para(doc, "The differentiators sit on top of this base. LLM-driven honeypots — where a language model "
          "generates shell output — are an active research direction for increasing interaction depth "
          "without running real vulnerable services; we bring that idea to course scope using a local "
          "model (Ollama). Keystroke dynamics is presented in Lecture 2 as a dynamic biometric for "
          "user authentication; we invert it to profile attackers — separating human typists from "
          "scripts pasting commands. SHAP makes each ML verdict auditable, and MITRE ATT&CK provides "
          "the standard tactic vocabulary a SOC analyst would use.")
para(doc, "The lectures motivate each remaining piece: Lecture 3 lists sandbox analysis and behavior "
          "blocking — our VM isolation is a sandbox and our classifier is a behavior-based detector. "
          "Lecture 4 lists detection and filtering — exercised by Slowloris/SYN scenarios and our "
          "rate-limit response. Lecture 2's password-guessing discussion is reproduced by Hydra and "
          "Burp Intruder sessions.")

doc.add_heading("4. Mapping to Course Material", 1)
para(doc, "Each component demonstrates specific lecture and lab content rather than being an "
          "unrelated ML exercise:")
table(doc, [
    ["Course material", "Concept", "Where it appears in the project"],
    ["Lecture 1 — Security Concepts", "Threat agents, active/passive attacks, attack surfaces, accountability", "Deception countermeasure; session audit trail; closed prevent→detect→respond loop"],
    ["Lecture 2 — Authentication", "Password guessing, dictionary attacks, MFA, dynamic biometrics", "SSH/HTTP brute-force capture; credential analysis; keystroke-rhythm attacker profiling"],
    ["Lecture 3 — Malicious Software", "Bots, trojans, propagation, sandbox analysis, behavior blocking", "Payload capture + quarantine + static analysis; sandboxed VM; bot-session classification"],
    ["Lecture 4 — DoS Attacks", "Flooding, Slowloris, botnets, detection & filtering", "Slowloris/SYN-flood sessions; rate-based features; automatic rate-limit response"],
    ["Labs 0–4", "VM internal network, recon, Burp Suite, Linux ACLs, Metasploit & Wireshark", "Same topology & tools extended into a capture → analyze → respond pipeline"],
    ["Beyond the course", "—", "LLM-adaptive deception, SHAP explainability, MITRE ATT&CK, wild-data evaluation"],
], widths=[2.2, 2.6, 2.8])

doc.add_heading("5. System Architecture", 1)
para(doc, "The lab arm runs on a single VirtualBox internal network (“lab”, e.g. 192.168.56.0/24) "
          "with no route to the real internet — a sandbox by construction:")
bullets(doc, [
    "Kali VM (attacker, .10): attack scripts — nmap/masscan, Hydra, Burp Intruder, gobuster/dirb, "
    "msfvenom payload delivery, Slowloris, hping3.",
    "Honeypot VM (.20): fake SSH (22), FTP (21) and HTTP-login (80) services; the SSH fake shell is "
    "backed by a local LLM (Ollama) with session context and a canned-response fallback; keystroke "
    "timing is captured per session; payload files are quarantined for analysis.",
    "Analysis host: JSON logs → feature extraction (pandas) → scikit-learn models + SHAP → ATT&CK "
    "tagging, IOC export, Flask dashboard.",
    "Response engine: consumes live ML verdicts and applies actions back on the honeypot — tar-pit "
    "delays, rate-limiting, block-rule generation.",
    "Wild arm (simulated): an internet-style attack mix generated by the same simulator, held out "
    "from training, used to study lab→wild domain shift. On the dev host the services listen on "
    "2222/2121/8080 and the dashboard on 5000.",
])
para(doc, "Data flow: attacker → honeypot service → JSON session log → feature extractor → ML models "
          "→ (dashboard view) and (response engine → action on honeypot).")

doc.add_heading("6. Honeypot Design", 1)
table(doc, [
    ["Emulated service", "What the attacker sees", "What we log"],
    ["SSH (22 / 2222)", "OpenSSH banner, login prompt, LLM-driven fake shell (Ollama + canned fallback)", "Credentials, commands, keystroke timing, duration, download attempts"],
    ["FTP (21 / 2121)", "vsftpd-style banner, USER/PASS, fake directory listing, PASV/EPSV data channel", "Credentials, commands (LIST/RETR/STOR), files requested"],
    ["HTTP login (80 / 8080)", "CMS/admin-style login form, plausible 403/404 responses", "Credential pairs, user-agent, probed paths, POST bodies"],
    ["Payload drop", "wget/curl/uploads appear to succeed", "File quarantined → SHA-256, strings, optional VirusTotal lookup"],
    ["Slowloris bait", "Web server tolerates very slow partial requests", "Connection-holding patterns, request rates"],
], widths=[1.6, 3.0, 2.9])
para(doc, "Key design choices:")
bullets(doc, [
    "Adaptive shell: each command is sent to the LLM with session context (prior commands, virtual "
    "filesystem state), so mkdir/cd/ls behave coherently within a session. If the model is "
    "unavailable the honeypot degrades to canned responses — logging is unaffected.",
    "Keystroke capture: per-command flight-time and paste flags enable the human-vs-script "
    "discriminator (Lecture 2 dynamic biometrics, inverted).",
    "Services look plausible-but-vulnerable (banners respond to fingerprinting; SSH accepts on the "
    "3rd attempt) to keep attackers engaged longer → richer sessions.",
    "All dangerous input (downloads, uploads) is logged and quarantined, never executed. Static "
    "analysis (SHA-256 + printable strings) runs on capture; a VirusTotal check is optional and "
    "skipped unless VT_API_KEY is set.",
])

doc.add_heading("7. Attack Scenarios and Dataset", 1)
para(doc, "Eight scripted scenarios generate the ground truth; every label maps to course material. "
          "A ninth, unlabeled 'wild' mix simulates internet-style traffic for the generalization study:")
table(doc, [
    ["Scenario", "Tool", "Label", "Course ref."],
    ["Port & service scanning", "nmap -sV, masscan", "recon", "Lab 1 / L1"],
    ["SSH brute force", "Hydra + rockyou.txt", "brute_force_ssh", "Lab 1–2 / L2"],
    ["Web login brute force", "Burp Intruder / script", "brute_force_http", "Lab 2 / L2"],
    ["Directory brute-forcing", "gobuster / dirb", "web_recon", "Lab 1 / L1"],
    ["Malware upload attempt", "msfvenom payload via wget/curl", "malware_delivery", "Lab 4 / L3"],
    ["Slowloris / SYN flood", "Slowloris script / hping3", "dos_attempt", "L4"],
    ["Manual interactive session", "Interactive exploration", "human_intruder", "L1 / L3"],
    ["Benign baseline", "Scripted normal logins", "benign", "—"],
    ["Simulated internet mix", "simulator 'wild' mode", "wild / unlabeled", "validation"],
], widths=[2.3, 2.2, 1.8, 1.2])
para(doc, f"The labeled set contains {N_LAB:,} sessions; the held-out wild set contains {N_WILD}. "
          "Class balance and service split are shown below. To avoid trivially-separable toy data, a "
          "fraction of sessions are drawn from a behaviorally confusable neighbor while keeping their "
          "true intent label (e.g. a human who downloads a tool resembles malware delivery; a "
          "low-and-slow brute force resembles a human). This introduces realistic, irreducible class "
          "overlap — discussed in §11.2 and §12.")
rows = [["Label", "Count", "Share"]]
for lab, n in sorted(labels.items(), key=lambda kv: -kv[1]):
    rows.append([lab, str(n), f"{n / N_LAB:.1%}"])
rows.append(["TOTAL", str(N_LAB), "100%"])
table(doc, rows, widths=[3.0, 1.5, 1.5])
para(doc, "Service split: " + ", ".join(f"{k} {v} ({v / N_LAB:.0%})" for k, v in services.most_common()) + ".",
     italic=True, size=10)
para(doc, "Reconstructed reference packet captures (scapy) for representative recon, brute-force and "
          "DoS exchanges are archived under data/pcaps/ alongside the JSON logs. These are "
          "reconstructions of the logged sessions for illustration, not live wire captures — see §12.")

doc.add_heading("8. Machine Learning Methodology", 1)
doc.add_heading("8.1 Features", 2)
para(doc, "ml/features.py maps each session record to ~36 numeric features in six groups:")
table(doc, [
    ["Category", "Example features"],
    ["Timing", "duration_s, hour_of_day, events_per_sec, n_connections"],
    ["Credentials", "n_creds, unique_users/passes, pw_entropy_mean, pw_common_ratio, user_eq_pass, sql_inject_hint"],
    ["Commands", "n_commands, cmd_diversity, n_recon_cmds, n_fs_cmds, n_download_cmds, n_persist_cmds, tool_hint_hits"],
    ["Behavioral (keystroke)", "ks_n_events, ks_flight_mean, ks_flight_std, ks_paste_ratio"],
    ["Engagement", "n_uploads, banner_grabbed"],
    ["Network / content", "n_http_reqs, unique_paths, path_diversity, juicy_path_hits, tool_ua_hit, pct_404, svc_ssh/ftp/http, src_port"],
], widths=[1.7, 5.8])
doc.add_heading("8.2 Models", 2)
bullets(doc, [
    "Classification — Random Forest (300 trees, balanced_subsample) vs Gradient Boosting; 5-fold "
    "stratified CV on the training split, final evaluation on a 25% stratified held-out split. "
    "SHAP TreeExplainer gives global importance and per-session top-3 reasons.",
    "Clustering — K-Means (k chosen 3–8 by silhouette) on standardized features for attacker "
    "profiles; DBSCAN as a density-based comparison that also labels outliers as noise.",
    "Anomaly detection — Isolation Forest trained on 'known' attack traffic, evaluated on a held-out "
    "class (novel-attack simulation) via flag rates and precision@k. The fitted forest is persisted "
    "inside model.joblib and used live by the predictor.",
    "ATT&CK tagging — rule/keyword mapping assigns each session MITRE ATT&CK tactics "
    "(reconnaissance, discovery, credential access, execution, persistence, exfiltration, impact, "
    "initial access).",
    "Generalization — the lab-trained model is scored on the simulated wild set; agreement with "
    "rule-based pseudo-labels measures domain shift.",
])

doc.add_heading("9. Adaptive Response Engine", 1)
para(doc, "The classifier's verdict drives an automated response, closing the Lecture 1 loop "
          "(prevent → detect → respond):")
table(doc, [
    ["Detected", "Automated response"],
    ["brute_force_ssh / http", "Tar-pit: each offence adds a flag; reply delay = min(8.0, 0.4 × 1.8^flags) s"],
    ["dos_attempt", "Rate-limit (tar-pit flag) + block(ip) + generated firewall rule (iptables/netsh) + IOC"],
    ["malware_delivery", "IOC with payload SHA-256 (payload already quarantined)"],
    ["recon / web_recon", "Watchlist IOC: correlate with later sessions to flag a returning attacker"],
    ["human_intruder", "High-priority alert IOC"],
    ["benign", "No action"],
], widths=[2.0, 5.5])
para(doc, "The tar-pit schedule for a repeat offender is 0.40, 0.72, 1.30, 2.33, 4.20, 7.56, then "
          "capped at 8.0 s per reply — measurably wasting the attacker's time while extending the "
          "session for richer capture. Every action writes an IOC entry (source IP, credentials "
          "attempted, payload hashes) and a block rule to data/ — a concrete defensive output, not "
          "just analysis. Actions are recorded to data/response_actions.jsonl.")

doc.add_heading("10. Dashboard and Desktop Console", 1)
para(doc, "A lightweight Flask dashboard (dashboard/app.py) tails the session log, extracts features "
          "for each new session, calls the exported model, and displays a live feed with predicted "
          "label, confidence, SHAP reasons, ATT&CK tag, anomaly flag and response actions. A "
          "customtkinter desktop console (gui.py) lets the operator pick which services to run, "
          "start/stop the stack, fire canned attacks (recon, web recon, SSH/HTTP/FTP brute force, "
          "Slowloris DoS, full wave) and watch sessions arrive live — no Kali needed for a quick "
          "demo. The console offers two modes: core mode runs the honeypot + ML scoring and records "
          "every verdict without acting on it; advanced mode additionally starts the dashboard and "
          "the automated response engine (tar-pit, rate-limit, block rules, IOC export). A single "
          "command (run_demo.py demo) starts services + response engine + dashboard and replays live "
          "attacks at localhost.")

doc.add_heading("11. Results and Evaluation", 1)
para(doc, "All numbers below are produced by ml/train.py and read live from artifacts/metrics.json; "
          "figures are the exported plots. Re-running run_demo.py prep reproduces them.")

doc.add_heading("11.1 Classification", 2)
para(doc, f"Best model: {M['best_model'].replace('_', ' ')}. On the {M['n_test']}-session held-out "
          f"split (train {M['n_train']}): accuracy {M['test_accuracy']:.4f}, macro-F1 "
          f"{M['test_f1_macro']:.4f}. 5-fold CV macro-F1: Random Forest "
          f"{M['candidates']['random_forest']['cv_f1_macro_mean']:.4f} "
          f"(±{M['candidates']['random_forest']['cv_f1_macro_std']:.4f}), Gradient Boosting "
          f"{M['candidates']['gradient_boosting']['cv_f1_macro_mean']:.4f} "
          f"(±{M['candidates']['gradient_boosting']['cv_f1_macro_std']:.4f}). Both exceed the 0.85 target.")
rows = [["Class", "F1"]]
for c, v in sorted(PC.items(), key=lambda kv: -kv[1]):
    rows.append([c, f"{v:.4f}"])
table(doc, rows, widths=[3.5, 1.5])
ABL = M.get("ablation_no_keystroke") or {}
if ABL:
    para(doc, f"Ablation study: retraining without the four keystroke-dynamics features "
              f"({', '.join(ABL['dropped_features'])}; {ABL['n_features']} features remain) yields "
              f"macro-F1 {ABL['test_f1_macro']:.4f} vs {M['test_f1_macro']:.4f} — a delta of "
              f"{M['test_f1_macro'] - ABL['test_f1_macro']:+.4f}. On synthetic data the behavioral "
              "features contribute marginally because classes are already separable by credential "
              "and command patterns; we expect them to matter more on noisy real-world traffic "
              "(Section 12 discusses this honestly).")
para(doc, "The hardest class is malware_delivery (F1 "
          f"{PC['malware_delivery']:.3f}): a typed, human-like malware drop overlaps human_intruder, "
          "and a malware session that leaves no upload is hard to distinguish from interactive "
          "exploration. brute_force_http and web_recon also confuse because scanners sometimes probe "
          "logins and brute-forcers sometimes dir-bust. These are exactly the realistic ambiguities "
          "the dataset was designed to contain — not labeling errors.")
figure(doc, "confusion_matrix.png", width=5.6,
       caption="Figure 1 — Confusion matrix on the held-out split (off-diagonal mass = genuine class overlap).")

doc.add_heading("11.2 Explainability (SHAP)", 2)
para(doc, "SHAP TreeExplainer values explain every verdict. Globally, credential count, HTTP request "
          "count, keystroke flight/paste and upload/download signals dominate; per-session top-3 "
          "reasons are exported to artifacts/shap_reasons.jsonl and shown live on the dashboard. This "
          "makes each classification auditable rather than a black box.")
figure(doc, "shap_summary.png", width=5.4,
       caption="Figure 2 — Global feature importance (mean |SHAP|).")

doc.add_heading("11.3 Attacker-profile clustering", 2)
para(doc, f"K-Means selected k={CL['kmeans_k']} (silhouette {CL['silhouette']:.3f}). Profiles map to "
          "credential-stuffer bots, web scanners, scripted intruders, human operators and probes. "
          f"DBSCAN (eps={CL['dbscan'].get('eps')}) found {CL['dbscan'].get('n_clusters')} density "
          f"clusters with {CL['dbscan'].get('noise_frac', 0):.0%} noise and silhouette "
          f"{CL['dbscan'].get('silhouette', 0):.3f}. DBSCAN recovers finer structure without fixing k "
          "but fragments the data and labels a quarter of it as outliers; K-Means gives the cleaner, "
          "interpretable attacker profiles we report. The keystroke features are what separate the "
          "human-operator cluster from the scripted/bot clusters.")
prof = CL["cluster_profiles"]
rows = [["Cluster", "n", "Profile"]]
for k in sorted(prof["n"], key=lambda x: int(x)):
    rows.append([k, str(prof["n"][k]), prof["profile"][k]])
table(doc, rows, widths=[1.0, 1.0, 4.0])

doc.add_heading("11.4 Anomaly detection (novel-attack simulation)", 2)
para(doc, f"The Isolation Forest is trained on all classes except '{AN['held_out_class']}', which is "
          "held out to simulate a novel attack. It flags "
          f"{AN['novel_flag_rate']:.1%} of the held-out novel sessions versus "
          f"{AN['known_flag_rate']:.1%} of known traffic (contamination 0.05). Ranking all sessions by "
          f"anomaly score, precision@k (k={AN['k']}) is {AN['precision_at_k']:.3f} — i.e. roughly "
          f"{AN['precision_at_k']:.0%} of the top-k most anomalous sessions truly are the novel class. "
          "The detector therefore surfaces unseen behavior well above chance, while the overlap "
          "between malware and human traffic keeps it from being perfect.")

doc.add_heading("11.5 MITRE ATT&CK tagging", 2)
para(doc, f"All {M['attck']['sessions_tagged']:,} sessions are tagged with observed tactics. Frequency:")
rows = [["Tactic", "Sessions"]]
for t, n in sorted(M["attck"]["tactic_freq"].items(), key=lambda kv: -kv[1]):
    rows.append([t, str(n)])
table(doc, rows, widths=[4.0, 1.5])

doc.add_heading("11.6 Lab → wild generalization", 2)
para(doc, f"The lab-trained model was scored on {WE['n_wild']} simulated internet-style 'wild' "
          f"sessions (never used in training). Predicted distribution: "
          + ", ".join(f"{k} {v:.1%}" for k, v in WE["pred_distribution"].items())
          + f". Agreement with rule-based pseudo-labels is {WE['rule_agreement']:.1%}. The wild mix is "
          "dominated by SSH brute force and scanners, as real internet background radiation is; the "
          "model transfers sensibly, with the residual disagreement concentrated on the same "
          "ambiguous brute/scanner boundary seen in the lab. Because the wild set is simulated, this "
          "is a domain-shift stress test, not a claim about real-VPS accuracy (§12).")

doc.add_heading("11.7 Response effectiveness", 2)
para(doc, "Under the tar-pit policy a repeat brute-forcer's per-reply delay grows 0.40 → 0.72 → 1.30 "
          "→ 2.33 → 4.20 → 7.56 → 8.0 s (capped). A 20-attempt scripted brute force that would "
          "normally finish in seconds is stretched by tens of seconds, while every attempt is still "
          "logged. DoS sources are blocked and a firewall rule is exported; the live demo shows the "
          "verdict, SHAP reason and action appearing on the dashboard within seconds of an attack.")

doc.add_heading("12. Limitations and Threats to Validity", 1)
bullets(doc, [
    "Synthetic training data. The labeled sessions are generated by attacks/simulator.py, modeled on "
    "the lecture/lab attack distributions — not captured from real attackers. Absolute accuracy "
    "figures therefore describe performance on this synthetic distribution.",
    "Simulated 'wild' set. The wild arm is a realistic internet-style mix produced by the same "
    "simulator, NOT a 48h public-VPS capture. The original proposal's VPS deployment was not carried "
    "out; lab→wild results are a domain-shift stress test, not real-world generalization.",
    "Reconstructed pcaps. data/pcaps/ holds scapy reconstructions of representative logged exchanges "
    "for illustration. They are not live Wireshark captures from the wire (no packet-capture driver "
    "was available on the dev host).",
    "Intentional class overlap. A fraction of sessions are generated from a confusable neighbor to "
    "avoid trivially-separable data; this caps achievable F1 and is the main source of residual "
    "error (especially malware vs human).",
    "LLM dependence is optional. The adaptive shell needs Ollama; without it the honeypot uses canned "
    "responses. Session-coherence realism is reduced in fallback mode, but logging and ML are "
    "unaffected.",
    "Low-interaction scope. The honeypot emulates service surfaces only; it does not run real "
    "vulnerable services, so post-exploitation behavior beyond the fake shell is not observed.",
])

doc.add_heading("13. Risks and Mitigations", 1)
table(doc, [
    ["Risk", "Mitigation"],
    ["LLM too slow / resource heavy", "Small Ollama model; canned-response fallback — logging and pipeline unaffected"],
    ["Exposure risk (if a VPS arm is added later)", "Low-interaction decoy only, no real services, restricted outbound, short window then teardown"],
    ["Emulating SSH convincingly is hard", "paramiko server-mode; LLM does the heavy lifting; worst case = credential-logging listener"],
    ["Unbalanced / trivially-separable dataset", "Scripted ratios + balanced class weights + intentional overlap; per-class F1 reporting"],
    ["Synthetic-data overclaim", "Explicit limitations section; simulated wild and reconstructed pcaps clearly labeled"],
    ["Scope creep", "Frozen core: LLM shell + 3 ML tasks + response loop; NLP-intent and honeynet left as future work"],
], widths=[2.6, 4.9])

doc.add_heading("14. Timeline (as executed)", 1)
table(doc, [
    ["Phase", "Weeks", "Milestone", "Status"],
    ["1 · Environment & honeypot core", "W1–W2", "VM net up; SSH+FTP+HTTP services + logger", "Done"],
    ["2 · LLM shell & attack toolkit", "W2–W3", "Adaptive shell live; 8 scenarios scripted", "Done"],
    ["3 · ML pipeline", "W3–W4", "Classifier + SHAP, clustering, anomaly, ATT&CK", "Done"],
    ["4 · Response & dashboard", "W5", "Tar-pit/blocklist live; wild-vs-lab eval", "Done"],
    ["5 · Report, demo & polish", "W6", "Final report, slides, executed notebooks, clean repo", "Done"],
], widths=[3.0, 0.9, 2.7, 0.9])

doc.add_heading("15. Conclusion and Future Work", 1)
para(doc, "This project takes the most common course idea — a honeypot — and rebuilds it to be "
          "different at every layer: the trap is intelligent (LLM-adaptive deception), the analysis "
          "is explainable and standardized (SHAP, ATT&CK), and the system acts on what it learns "
          "(response engine, IOC export). It unifies Lectures 1–4 and Labs 0–4 into one coherent "
          "system, delivered as a working, reproducible repository with a live demo, executed "
          "notebooks and an honest evaluation. The classifier exceeds its target on a realistically "
          "overlapping dataset, and every verdict is explainable and actionable.")
para(doc, "Future work: (1) deploy the identical image on a real public VPS for a genuine wild "
          "capture and re-run the generalization study; (2) live Wireshark pcaps from the lab "
          "network; (3) command-intent NLP (TF-IDF/bigram) as a stretch feature; (4) a multi-node "
          "honeynet with cross-session correlation; (5) richer keystroke dwell-time capture from a "
          "real interactive client.")

doc.add_heading("References", 1)
for ref in [
    "W. Stallings, L. Brown — Computer Security: Principles and Practice, Pearson, 2018 (course textbook).",
    "C-CS442 Lecture Slides 1–4, Dr. Ibrahim Gomaa, EUI, Fall 2026.",
    "C-CS442 Lab Slides 0–4 (VM setup, recon techniques, HTTP proxying, Linux basics, malware analysis).",
    "NIST SP 800-63-3 Digital Authentication Guideline; NISTIR 7298 Glossary of Key Information Security Terms.",
    "F. Pedregosa et al. — “Scikit-learn: Machine Learning in Python”, JMLR 12, 2011.",
    "S. Lundberg, S.-I. Lee — “A Unified Approach to Interpreting Model Predictions” (SHAP), NeurIPS 2017.",
    "MITRE ATT&CK Framework — https://attack.mitre.org/",
    "Ollama — local LLM runtime; Paramiko SSH library; Cowrie honeypot (design reference); Scapy.",
]:
    doc.add_paragraph(ref, style="List Number")

doc.add_heading("Appendix A — Reproduction", 1)
para(doc, "From the ai_honeypot/ directory (Python 3.13):")
for line in [
    "pip install -r requirements.txt            # runtime deps",
    "pip install -r requirements-dev.txt        # tests, notebooks, pcaps, doc generation",
    "python run_demo.py prep                    # generate dataset + train (writes artifacts/)",
    "python run_demo.py demo                    # services + response + dashboard + live attacks",
    "python gui.py                              # desktop console (pick services, fire attacks)",
    "python -m pytest tests/ -q                 # unit + regression tests",
    "python notebooks/make_notebooks.py         # rebuild notebooks, then execute with jupyter",
    "python ../Extracted/make_docs.py           # regenerate this report + workload plan",
]:
    doc.add_paragraph(line, style="List Bullet")

doc.save(os.path.join(ROOT, "AI_Honeypot_Technical_Report.docx"))
print("Saved FINAL technical report")

# =================================================================
# DOCUMENT 2: WORKLOAD PLAN (executed)
# =================================================================
doc = base_doc()
title_page(
    doc,
    ["AI-Powered Honeypot", "Workload Plan"],
    "Task Breakdown & Execution Record — Equal Share",
    [(TEAM, True),
     ("Instructor: Dr. Ibrahim Gomaa", False),
     ("December 2026", False)],
)

doc.add_heading("How to read this plan", 1)
para(doc, "Every task has a definition of done (DoD). A task counts only when its artifact works and "
          "is committed to the repository. The workload is split equally: each member owns one "
          "pipeline stage end-to-end plus a share of cross-cutting work (dataset review, demo "
          "rehearsals, report sections). This document records the plan as executed; the final "
          "status of each stage is summarized at the end.")
para(doc, "Member 4 — Youssef: Platform, Integration & Documentation. The fourth seat was open "
          "during planning; Youssef's duties were integrated and the seat is now filled.",
     italic=True)

table(doc, [
    ["Member", "Role", "Owns", "Shared duties"],
    ["Adham Sobhy", "Honeypot Developer", "Fake services + optional LLM shell, keystroke-aware logger, virtual fs, quarantine", "Services must stay up during all attack runs; demo co-lead"],
    ["Mohamed Maged", "Attack & Wild-Data Engineer", "VM lab net, Kali attack runs, pcaps, Snort comparison, VPS wild arm", "Feeds Adham's honeypot; labels sanity-checked by Yassin"],
    ["Yassin Sameh", "ML Engineer", "Features, classifier + SHAP, clustering, anomaly, ATT&CK map, wild-vs-lab eval + ablation", "Log schema with Adham; interprets results for report"],
    ["Youssef", "Platform & Delivery Lead", "Response engine, dashboard, console, report, slides, video, repo polish", "Integration owner; demo rehearsal lead"],
], widths=[1.3, 1.7, 2.6, 1.9])

doc.add_heading("Member 1 — Adham Sobhy: Honeypot Development", 1)
para(doc, "Goal: a working multi-service honeypot that logs rich, structured data and survives real attacks.", italic=True)
table(doc, [
    ["#", "Task", "Details", "Definition of Done"],
    ["A1", "Repo & skeleton", "Git repo, folder layout, config.yaml, requirements.txt", "Teammates clone & run"],
    ["A2", "Session logger + schema", "JSONL: one record/session — IP/port, timestamps, keystroke deltas, credentials, commands, requests, uploads; schema.md", "Valid JSON per session; schema.md + validator"],
    ["A3", "Fake SSH service", "paramiko server: OpenSSH banner, auth (accept on 3rd try), slow-human auth window, exec mode, interactive shell, keystroke timing, paste detection", "ssh -p 2222 works end-to-end; brute force logged"],
    ["A4", "Fake FTP service", "USER/PASS, fake LIST, PASV/EPSV data channel, STOR→quarantine; per-IP campaign aggregation", "ftplib + Hydra FTP mode work; brute force = one session"],
    ["A5", "Fake HTTP login", "Flask CMS/admin page; POST /login cred capture; dir-busting catch-all; scan/login session split", "Burp Intruder + gobuster visible as separate labeled sessions"],
    ["A6", "LLM-adaptive shell (stretch)", "Commands → Ollama with session context + virtual fs; canned fallback; timeout guard", "Coherent mkdir/cd/ls when enabled; canned path always works"],
    ["A7", "Traps & payload capture", "Slowloris-tolerant endpoint; wget/curl/upload payloads quarantined (sha256 + strings)", "Payload sessions logged; files stored in data/quarantine/"],
    ["A8", "Hardening & tests", "Realistic banners/delays; edge cases (slow auth, exec mode, idle shells); pytest", "pytest green; survives Maged's Kali attack run without crashes"],
], widths=[0.5, 1.5, 3.4, 2.1])

doc.add_heading("Member 2 — Mohamed Maged: Attack & Wild-Data Engineering", 1)
para(doc, "Goal: real tools attack the honeypot, real internet attacks it too — both become evidence.", italic=True)
table(doc, [
    ["#", "Task", "Details", "Definition of Done"],
    ["M1", "Network topology", "VirtualBox internal net 'lab' (extends Lab 0): Kali .10, honeypot .20 — or dev-host ports 2222/2121/8080", "VMs ping; services reachable from Kali"],
    ["M2", "Recon attacks", "nmap -sV/-sS, masscan, gobuster/dirb/nikto vs honeypot (Lab 1 tools)", "recon + web_recon sessions logged from real tools"],
    ["M3", "Brute-force attacks", "Hydra SSH+FTP (rockyou subset), Burp Intruder / python HTTP fuzzer", "brute_force_* sessions logged; creds captured"],
    ["M4", "Malware delivery", "msfvenom payloads (Lab 4) fetched via wget/curl/upload inside sessions", "malware_delivery sessions + quarantined files"],
    ["M5", "DoS scenarios", "slowloris.py + hping3 SYN flood (short controlled bursts)", "dos_attempt sessions + block rule generated"],
    ["M6", "Human & benign traffic", "Interactive manual sessions (real typing); benign scripted logins", "human_intruder + benign labels present"],
    ["M7", "VPS wild arm", "Deploy per deploy/VPS_WILD.md: low-interaction only, egress-restricted, ~48h collect, export logs, destroy VPS", "Real attacker sessions in data/wild/ + teardown verified"],
    ["M8", "PCAPs + Snort comparison", "tcpdump/tshark during Kali runs → data/pcaps/; run snort/rules.rules on captures; export alerts", "PCAPs archived; Snort alert counts per class in report"],
], widths=[0.5, 1.5, 3.4, 2.1])

doc.add_heading("Member 3 — Yassin Sameh: Machine Learning", 1)
para(doc, "Goal: sessions in → attack type + attacker profile + explanation + ATT&CK tag out — proven, not assumed.", italic=True)
table(doc, [
    ["#", "Task", "Details", "Definition of Done"],
    ["Y1", "Log schema", "Define JSON schema with Adham (incl. keystroke-timing fields)", "schema.md + validator"],
    ["Y2", "Feature extractor", "features.py: JSONL → DataFrame (~35 features, 6 groups)", "DataFrame reproducible from logs"],
    ["Y3", "EDA notebook", "Class balance, distributions, correlations — incl. new brute_force_ftp class", "01_eda.ipynb (executed)"],
    ["Y4", "Classifier + SHAP", "RF/GBM, stratified CV, per-class F1, confusion matrix; SHAP reasons (TreeExplainer + permutation fallback)", f"Macro-F1 {M['test_f1_macro']:.3f} ≥ 0.85; 02_classification.ipynb"],
    ["Y5", "Clustering", "K-Means/DBSCAN attacker profiles; silhouette", "03_clustering.ipynb + interpretation"],
    ["Y6", "Anomaly detection", "Isolation Forest on known attacks; held-out malware class; precision@k", "04_anomaly.ipynb"],
    ["Y7", "ATT&CK + wild-vs-lab eval", "Rule/keyword tactic tagging; lab model scored on wild set — simulated now, REAL VPS data when M7 lands; write the comparison", "05_attck_wild.ipynb + findings incl. real-wild numbers"],
    ["Y8", "Model export + ablation", "joblib pipeline + predict(session); ablation: retrain without ks_* features → macro-F1 delta", "Dashboard & response engine import it; ablation delta in metrics.json"],
], widths=[0.5, 1.5, 3.4, 2.1])

doc.add_heading("Member 4 — Youssef: Platform, Integration & Delivery", 1)
para(doc, "Goal: everything glued together, demonstrable, self-defending, polished, and submittable.", italic=True)
table(doc, [
    ["#", "Task", "Details", "Definition of Done"],
    ["P1", "Dashboard", "Flask: live feed, label, SHAP reason, ATT&CK tag, anomaly, actions", "Live attack → labeled, explained row <5s"],
    ["P2", "Response engine", "Label→action: tar-pit, rate-limit, block-rule/IOC export; core/advanced modes", "Detected brute-force measurably slowed; verdicts recorded in core mode"],
    ["P3", "Desktop console", "customtkinter gui.py: pick services, advanced switch, attack buttons, live feed", "gui.py runs the demo without Kali"],
    ["P4", "Integration", "Wire honeypot → extractor → model → response/dashboard; run_demo.py + full_test.py", "Clean-clone run works; full_test 6/6 verdicts correct"],
    ["P5", "Testing", "Unit + regression tests; edge cases (empty/malformed sessions, LLM offline, slow auth)", "pytest green (19+)"],
    ["P6", "Report final pass", "Screenshots (GUI feed, dashboard, quarantine, metrics.json); Snort-vs-ML paragraph; references; refresh all metrics numbers", "Report complete, numbers match artifacts/metrics.json"],
    ["P7", "Slides + rehearsal", "Per-member demo split (Adham honeypot / Maged attacks / Yassin ML / Youssef platform); two rehearsals", "Rehearsed end-to-end"],
    ["P8", "Video + repo polish", "Record clean demo run (backup + appendix); AGENTS.md reproduction note; remove pycache/test logs/stray files", "Doctor reproduces in <5 min; repo clean"],
], widths=[0.5, 1.5, 3.4, 2.1])

doc.add_heading("Cross-cutting responsibilities (everyone)", 1)
bullets(doc, [
    "Dataset review — spot-check labeled sessions before ML training.",
    "Safety — decoy only, no real services; any future VPS arm gets a reviewed checklist and teardown.",
    "Lecture mapping — each member writes the report bullet connecting their component to lecture content.",
    "Weekly 30-min sync — each person shows a working artifact, not promises.",
    "Two full demo rehearsals before the presentation.",
])

doc.add_heading("Execution status (final)", 1)
table(doc, [
    ["Stage", "Delivered artifact", "Result"],
    ["Honeypot", "honeypot/ (SSH/FTP/HTTP + LLM shell + VFS + quarantine + logger)", "Working; pytest green"],
    ["Attacks & data", "attacks/ + data/logs + data/wild + data/pcaps", f"{N_LAB:,} labeled + {N_WILD} wild"],
    ["ML", "ml/ + artifacts/ + notebooks 01–05", f"macro-F1 {M['test_f1_macro']:.3f}, acc {M['test_accuracy']:.3f}"],
    ["Response", "response/ (tar-pit, block rules, IOCs)", "Live; actions logged"],
    ["Platform & docs", "dashboard/ + gui.py + report + slides + README", "Live demo + final docs"],
], widths=[1.3, 4.0, 2.2])

doc.add_heading("Definition of project success", 1)
for item in [
    "Live demo: attack → honeypot logs → dashboard shows label + SHAP reason → tar-pit slows the attacker.",
    "LLM shell holds a coherent fake session (mkdir/cd/ls without breaking character); canned fallback works offline.",
    f"Classifier macro-F1 ≥ 0.85 on held-out sessions (achieved {M['test_f1_macro']:.3f}); interpretable attacker clusters.",
    "Lab→wild generalization measured on the VPS-collected real wild set (fallback: simulated wild if deploy window missed).",
    "Signature-vs-ML comparison: Snort alerts on Kali pcaps contrasted with our classifier verdicts on the same traffic.",
    "Every lecture (1–4) and lab (0–4) is referenced in the final report.",
    "Clean repository the doctor can reproduce in under 5 minutes; demo video recorded as backup.",
]:
    doc.add_paragraph(item, style="List Number")

doc.save(os.path.join(ROOT, "AI_Honeypot_Workload_Plan.docx"))
print("Saved workload plan (execution record)")