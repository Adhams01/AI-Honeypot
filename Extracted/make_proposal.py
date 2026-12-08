"""AI Honeypot FINAL presentation deck — dark theme + fake-transition design.

Reads live results from ai_honeypot/artifacts/metrics.json and embeds the exported
figures. Run:  python Extracted/make_proposal.py

Fake-motion devices (no real PPT transitions):
  - left nav rail: section highlight moves down as slides progress
  - bottom progress bar: fills slide by slide
  - stage chips (ATK/TRAP/ML/RSP): highlight moves across pipeline slides
"""
import json
import os

from pptx import Presentation
from pptx.util import Inches, Pt
from pptx.dml.color import RGBColor
from pptx.enum.text import PP_ALIGN, MSO_ANCHOR
from pptx.enum.shapes import MSO_SHAPE

ROOT = r"C:\Users\Adham Sobhy\Downloads\Computer Security Project"
ART = os.path.join(ROOT, "ai_honeypot", "artifacts")
with open(os.path.join(ART, "metrics.json"), encoding="utf-8") as f:
    M = json.load(f)
PC = M["per_class_f1"]
CL = M["clustering"]
AN = M["anomaly"]
WE = M["wild_eval"]

# ---- dark palette ----
BG = RGBColor(0x0B, 0x12, 0x20)
PANEL = RGBColor(0x13, 0x1C, 0x2E)
RAIL = RGBColor(0x0F, 0x17, 0x29)
BORDER = RGBColor(0x26, 0x33, 0x4F)
TRACK = RGBColor(0x1B, 0x27, 0x45)
TXT = RGBColor(0xE8, 0xED, 0xF5)
BODY = RGBColor(0xB0, 0xBC, 0xD4)
MUTED = RGBColor(0x66, 0x74, 0x8F)
ACCENT = RGBColor(0xE8, 0x8D, 0x2A)
TEAL = RGBColor(0x2B, 0xA5, 0xBF)
GREEN = RGBColor(0x3F, 0xA4, 0x5B)
RED = RGBColor(0xC2, 0x55, 0x55)
NAVYC = RGBColor(0x2C, 0x3E, 0x63)
WHITE = RGBColor(0xFF, 0xFF, 0xFF)

prs = Presentation()
prs.slide_width = Inches(13.333)
prs.slide_height = Inches(7.5)
BLANK = prs.slide_layouts[6]
SW, SH = prs.slide_width, prs.slide_height
_page = [0]
TOTAL_CONTENT = 19
NAV = ["IDEA", "FIT", "SYSTEM", "DATA", "AI", "RESULTS", "PLAN", "WRAP"]
CX, CW = 1.95, 10.95          # content area right of the rail


def rect(slide, x, y, w, h, color, line=None, rounded=False):
    shape = MSO_SHAPE.ROUNDED_RECTANGLE if rounded else MSO_SHAPE.RECTANGLE
    shp = slide.shapes.add_shape(shape, x, y, w, h)
    if rounded:
        try:
            shp.adjustments[0] = 0.06
        except Exception:
            pass
    shp.fill.solid()
    shp.fill.fore_color.rgb = color
    if line:
        shp.line.color.rgb = line
        shp.line.width = Pt(1)
    else:
        shp.line.fill.background()
    shp.shadow.inherit = False
    return shp


def textbox(slide, x, y, w, h, lines, anchor=MSO_ANCHOR.TOP):
    tb = slide.shapes.add_textbox(x, y, w, h)
    tf = tb.text_frame
    tf.word_wrap = True
    tf.vertical_anchor = anchor
    first = True
    for ln in lines:
        text, size, bold, color = ln[0], ln[1], ln[2], ln[3]
        align = ln[4] if len(ln) > 4 else PP_ALIGN.LEFT
        space = ln[5] if len(ln) > 5 else 6
        bullet = ln[6] if len(ln) > 6 else False
        p = tf.paragraphs[0] if first else tf.add_paragraph()
        first = False
        p.alignment = align
        p.space_after = Pt(space)
        run = p.add_run()
        run.text = ("▪  " + text) if bullet else text
        run.font.size = Pt(size)
        run.font.bold = bold
        run.font.color.rgb = color
        run.font.name = "Calibri"
    return tb


def rail(slide, active):
    rect(slide, 0, 0, Inches(1.55), SH, RAIL)
    rect(slide, Inches(1.55), 0, Pt(1.6), SH, BORDER)
    textbox(slide, Inches(0.22), Inches(0.35), Inches(1.2), Inches(0.9),
            [("CS442", 12, True, ACCENT),
             ("final", 9, False, MUTED)])
    y = 1.45
    for i, name in enumerate(NAV):
        on = (i == active)
        rect(slide, Inches(0.26), Inches(y + 0.10), Inches(0.14), Inches(0.14),
             ACCENT if on else BORDER, rounded=True)
        textbox(slide, Inches(0.5), Inches(y - 0.02), Inches(1.0), Inches(0.45),
                [(name, 11, on, ACCENT if on else MUTED)])
        if on:
            rect(slide, Inches(0.0), Inches(y + 0.02), Pt(3.5), Inches(0.32), ACCENT)
        y += 0.60
    textbox(slide, Inches(0.22), Inches(6.95), Inches(1.2), Inches(0.5),
            [("EUI · Fall 2026", 8, False, MUTED)])


def progress(slide):
    _page[0] += 1
    rect(slide, Inches(CX), Inches(7.16), Inches(10.55), Pt(2.5), TRACK)
    w = 10.55 * _page[0] / TOTAL_CONTENT
    rect(slide, Inches(CX), Inches(7.16), Inches(w), Pt(2.5), ACCENT)
    textbox(slide, Inches(12.55), Inches(7.05), Inches(0.7), Inches(0.3),
            [(f"{_page[0]:02d}", 10, True, ACCENT, PP_ALIGN.RIGHT)])


def stage_chips(slide, active_idx):
    names = ["ATK", "TRAP", "ML", "RSP"]
    x = 9.55
    for i, nm in enumerate(names):
        on = (i == active_idx)
        rect(slide, Inches(x), Inches(0.32), Inches(0.72), Inches(0.3),
             ACCENT if on else TRACK, rounded=True)
        textbox(slide, Inches(x), Inches(0.345), Inches(0.72), Inches(0.26),
                [(nm, 10, on, WHITE if on else MUTED, PP_ALIGN.CENTER)])
        x += 0.82


def content_slide(title, active, subtitle=None, stage=None):
    s = prs.slides.add_slide(BLANK)
    rect(s, 0, 0, SW, SH, BG)
    rail(s, active)
    rect(s, Inches(1.78), Inches(0.28), Pt(3.5), Inches(0.5), ACCENT)
    textbox(s, Inches(1.95), Inches(0.22), Inches(9), Inches(0.65),
            [(title, 25, True, TXT)])
    if subtitle:
        textbox(s, Inches(9.55), Inches(0.42), Inches(3.6), Inches(0.4),
                [(subtitle, 10.5, False, MUTED, PP_ALIGN.RIGHT)])
    if stage is not None:
        stage_chips(s, stage)
    progress(s)
    return s


def card(slide, x, y, w, h, title, body_lines, accent=NAVYC, title_size=14, body_size=12):
    rect(slide, x, y, w, h, PANEL, line=BORDER, rounded=True)
    rect(slide, x, y, w, Inches(0.4), accent, rounded=True)
    textbox(slide, x + Inches(0.15), y + Inches(0.04), w - Inches(0.3), Inches(0.34),
            [(title, title_size, True, WHITE)])
    lines = []
    for bl in body_lines:
        if isinstance(bl, tuple):
            lines.append(bl)
        else:
            lines.append((bl, body_size, False, BODY, PP_ALIGN.LEFT, 4))
    textbox(slide, x + Inches(0.15), y + Inches(0.5), w - Inches(0.3), h - Inches(0.58), lines)


def metric_card(slide, x, y, w, h, value, label, color):
    rect(slide, x, y, w, h, PANEL, line=BORDER, rounded=True)
    textbox(slide, x, y + Inches(0.12), w, Inches(0.6),
            [(value, 30, True, color, PP_ALIGN.CENTER)])
    textbox(slide, x, y + Inches(0.78), w, Inches(0.4),
            [(label, 11.5, False, MUTED, PP_ALIGN.CENTER)])


def flow_box(slide, x, y, w, h, title, body, color, title_size=15, body_size=11.5):
    bx = rect(slide, x, y, w, h, color, rounded=True)
    tf = bx.text_frame
    tf.word_wrap = True
    tf.vertical_anchor = MSO_ANCHOR.MIDDLE
    tf.margin_left = Inches(0.06)
    tf.margin_right = Inches(0.06)
    p = tf.paragraphs[0]
    p.alignment = PP_ALIGN.CENTER
    r = p.add_run(); r.text = title
    r.font.size = Pt(title_size); r.font.bold = True; r.font.color.rgb = WHITE; r.font.name = "Calibri"
    for line in body.split("\n"):
        p2 = tf.add_paragraph(); p2.alignment = PP_ALIGN.CENTER
        p2.space_before = Pt(2)
        r2 = p2.add_run(); r2.text = line
        r2.font.size = Pt(body_size); r2.font.color.rgb = WHITE; r2.font.name = "Calibri"


def arrow(slide, x, y):
    textbox(slide, x, y, Inches(0.5), Inches(0.55), [("→", 26, True, ACCENT, PP_ALIGN.CENTER)])


def picture(slide, filename, x, y, width):
    p = os.path.join(ART, filename)
    if os.path.exists(p):
        slide.shapes.add_picture(p, Inches(x), Inches(y), width=Inches(width))


def table(slide, data, x, y, w, h, col_widths=None, header=True, fsize=12.5):
    rows, cols = len(data), len(data[0])
    gt = slide.shapes.add_table(rows, cols, Inches(x), Inches(y), Inches(w), Inches(h))
    tbl = gt.table
    if col_widths:
        for i, cw in enumerate(col_widths):
            tbl.columns[i].width = Inches(cw)
    for r in range(rows):
        for c in range(cols):
            cell = tbl.cell(r, c)
            cell.text = str(data[r][c])
            cell.margin_left = Inches(0.1)
            cell.margin_right = Inches(0.07)
            cell.margin_top = Inches(0.04)
            cell.margin_bottom = Inches(0.04)
            cell.vertical_anchor = MSO_ANCHOR.MIDDLE
            for p in cell.text_frame.paragraphs:
                for run in p.runs:
                    run.font.size = Pt(fsize)
                    run.font.name = "Calibri"
                    if r == 0 and header:
                        run.font.bold = True
                        run.font.color.rgb = WHITE
                    else:
                        run.font.color.rgb = BODY
            cell.fill.solid()
            if r == 0 and header:
                cell.fill.fore_color.rgb = NAVYC
            elif r % 2 == 0:
                cell.fill.fore_color.rgb = PANEL
            else:
                cell.fill.fore_color.rgb = RGBColor(0x0F, 0x16, 0x26)
    return tbl


def bullets(slide, items, x=CX, y=1.35, w=CW, h=5.3, size=15):
    lines = []
    for it in items:
        if isinstance(it, tuple):
            txt, lvl = it
        else:
            txt, lvl = it, 0
        if lvl == 0:
            lines.append((txt, size, True if txt.endswith(":") else False, TXT, PP_ALIGN.LEFT, 9, True))
        else:
            lines.append(("    " + txt, size - 2, False, BODY, PP_ALIGN.LEFT, 5, True))
    textbox(slide, Inches(x), Inches(y), Inches(w), Inches(h), lines)


# ================= SLIDE 1: TITLE =================
s = prs.slides.add_slide(BLANK)
rect(s, 0, 0, SW, SH, BG)
rect(s, 0, Inches(6.85), SW, Pt(3), ACCENT)
rect(s, Inches(0.9), Inches(1.8), Inches(0.13), Inches(2.4), ACCENT)
textbox(s, Inches(0.9), Inches(0.7), Inches(11.5), Inches(0.6),
        [("C-CS442   |   INTRODUCTION TO COMPUTER SECURITY   |   FALL 2026",
          13, True, TEAL)])
textbox(s, Inches(1.15), Inches(1.9), Inches(11.6), Inches(2.2),
        [("AI-Powered Honeypot", 52, True, TXT),
         ("in a Virtual Network", 52, True, TXT)])
textbox(s, Inches(1.15), Inches(4.3), Inches(11.6), Inches(0.6),
        [("AI deceives the attacker.  ML explains the attack.  The system fights back.",
          19, False, ACCENT)])
rect(s, Inches(1.15), Inches(5.1), Inches(10.9), Pt(1.5), BORDER)
textbox(s, Inches(1.15), Inches(5.3), Inches(11.6), Inches(1.4),
        [("FINAL PROJECT SUBMISSION", 14, True, TXT),
         ("Adham Sobhy    ·    Mohamed Maged    ·    Yassin Sameh", 16, False, BODY),
         ("Instructor: Dr. Ibrahim Gomaa   —   Egypt University of Informatics (EUI)   —   December 2026",
          12, False, MUTED)])
textbox(s, Inches(11.9), Inches(7.0), Inches(1.2), Inches(0.3),
        [("00", 10, False, MUTED, PP_ALIGN.RIGHT)])

# ================= SLIDE 2: MOTIVATION =================
s = content_slide("Motivation & Problem Statement", 0, "Why this project?")
card(s, Inches(CX), Inches(1.35), Inches(5.3), Inches(4.55), "THE PROBLEM", [
    ("Internet-facing systems are probed constantly —", 13.5, False, TXT, PP_ALIGN.LEFT, 4),
    ("scans, brute-force logins, malware delivery.", 13.5, False, TXT, PP_ALIGN.LEFT, 10),
    ("•  Attackers need one weakness; defenders", 13, False, BODY, PP_ALIGN.LEFT, 5),
    ("    must close them all.", 13, False, BODY, PP_ALIGN.LEFT, 8),
    ("•  Defenders rarely see what attackers do", 13, False, BODY, PP_ALIGN.LEFT, 5),
    ("    after connecting.", 13, False, BODY, PP_ALIGN.LEFT, 8),
    ("•  A static decoy is fingerprinted in minutes", 13, False, BODY, PP_ALIGN.LEFT, 5),
    ("    — attackers disengage, data stays shallow.", 13, False, BODY, PP_ALIGN.LEFT, 8),
    ("•  Raw logs are huge; nobody can triage", 13, False, BODY, PP_ALIGN.LEFT, 5),
    ("    thousands of sessions by hand.", 13, False, BODY, PP_ALIGN.LEFT, 5),
], accent=RED)
card(s, Inches(7.4), Inches(1.35), Inches(5.3), Inches(4.55), "OUR ANSWER", [
    ("A honeypot with no legitimate users — every", 13.5, False, TXT, PP_ALIGN.LEFT, 4),
    ("connection it receives is hostile by definition.", 13.5, False, TXT, PP_ALIGN.LEFT, 10),
    ("•  LLM-adaptive shell keeps attackers engaged", 13, False, BODY, PP_ALIGN.LEFT, 5),
    ("    → richer behavioral data.", 13, False, BODY, PP_ALIGN.LEFT, 8),
    ("•  Lab tools + a simulated internet-style", 13, False, BODY, PP_ALIGN.LEFT, 5),
    ("    wild mix generate the dataset.", 13, False, BODY, PP_ALIGN.LEFT, 8),
    ("•  ML classifies, explains and tags every", 13, False, BODY, PP_ALIGN.LEFT, 5),
    ("    session automatically.", 13, False, BODY, PP_ALIGN.LEFT, 8),
    ("•  A response engine acts on the verdicts —", 13, False, BODY, PP_ALIGN.LEFT, 5),
    ("    the system fights back.", 13, False, BODY, PP_ALIGN.LEFT, 5),
], accent=GREEN)
textbox(s, Inches(CX), Inches(6.15), Inches(CW), Inches(0.7),
        [("One pipeline: capture → explain → respond, demonstrated live and evaluated honestly.",
          14.5, True, TEAL, PP_ALIGN.CENTER)])

# ================= SLIDE 3: OVERVIEW =================
s = content_slide("Project Overview", 0, "The big picture")
textbox(s, Inches(CX), Inches(1.15), Inches(CW), Inches(0.9),
        [("A low-interaction honeypot powered by a local LLM inside a VirtualBox virtual network. "
          "Lab tools and a simulated internet-style wild mix generate labeled + wild datasets; an ML "
          "brain classifies, explains and tags every session — then a response engine acts on it.",
          14.5, False, BODY)])
flow_box(s, Inches(1.98), Inches(2.5), Inches(2.55), Inches(2.3),
         "ATTACKERS", "Kali VM\nnmap • Hydra • Burp\nmsfvenom • Slowloris\n+ simulated wild mix", TEAL)
arrow(s, Inches(4.56), Inches(3.35))
flow_box(s, Inches(4.88), Inches(2.5), Inches(2.55), Inches(2.3),
         "AI HONEYPOT", "LLM-adaptive\nSSH / FTP / HTTP\nkeystroke capture\nsession JSON logs", NAVYC)
arrow(s, Inches(7.46), Inches(3.35))
flow_box(s, Inches(7.78), Inches(2.5), Inches(2.55), Inches(2.3),
         "ML BRAIN", "classify • cluster\nanomaly detection\nSHAP explanations\nATT&CK tactic tags", ACCENT)
arrow(s, Inches(10.36), Inches(3.35))
flow_box(s, Inches(10.68), Inches(2.5), Inches(2.55), Inches(2.3),
         "RESPONSE", "tar-pit • rate-limit\nauto blocklist + IOCs\nlive dashboard + alerts", GREEN)
textbox(s, Inches(CX), Inches(5.35), Inches(CW), Inches(0.5),
        [("Delivered:  working honeypot   ·   explainable ML models   ·   self-defending response   ·   live demo + report",
          13.5, True, TXT, PP_ALIGN.CENTER)])

# ================= SLIDE 4: FITS COURSE =================
s = content_slide("Why This Fits the Course", 1, "Doctor's hints → our design")
table(s, [
    ["Requirement / Hint", "How our project answers it"],
    ["Honeypot", "Core deliverable: multi-service decoy (SSH / FTP / HTTP) — AI-adaptive, not static"],
    ["Virtual network", "VirtualBox internal network — Kali attacker + honeypot VM (simulated wild arm)"],
    ["Sandbox", "Isolated VM absorbs attacks safely; captured payloads analyzed in a sandboxed pipeline"],
    ["Machine learning / AI", "LLM-driven deception + classification, clustering, anomaly detection, SHAP"],
    ["\"Do what I explain in lectures\"", "We implement + demonstrate attacks & defenses from Lectures 1–4"],
    ["\"Same idea but different\"", "Five differentiators no basic honeypot has — next slide"],
], CX, 1.3, CW, 4.6, col_widths=[3.5, 7.45], fsize=13.5)
textbox(s, Inches(CX), Inches(6.15), Inches(CW), Inches(0.6),
        [("Runs on the Lab 0 environment; attack tools are exactly the ones taught in Labs 1, 2 and 4.",
          13, False, MUTED, PP_ALIGN.CENTER)])

# ================= SLIDE 5: DIFFERENTIATORS =================
s = content_slide("What Makes Ours Different", 1, "Same idea — new league")
cards = [
    ("LLM-ADAPTIVE SHELL", "A local LLM (Ollama) plays a real Linux server — context-aware, session-consistent replies.",
     "Generative AI inside the trap — rare at course level.", TEAL),
    ("SELF-DEFENDING LOOP", "ML verdicts trigger live responses: tar-pit slowdowns, auto block rules, alerts.",
     "Closes prevent→detect→respond — not just detection.", GREEN),
    ("WILD-VS-LAB EVALUATION", "A simulated internet-style mix tests whether lab-trained ML transfers under domain shift.",
     "An honest generalization stress test.", NAVYC),
    ("KEYSTROKE PROFILING", "Inter-keystroke timing separates human typists from pasted scripts.",
     "Lecture-2 dynamic biometrics applied to attackers.", ACCENT),
    ("EXPLAINABLE + ATT&CK", "SHAP shows why each label was chosen; sessions tagged with MITRE ATT&CK tactics.",
     "SOC-grade output instead of black-box ML.", RGBColor(0x6A, 0x5A, 0xC8)),
    ("IOC GENERATION", "Auto-export source IPs, credential pairs and payload hashes into a usable blocklist.",
     "A real defensive artifact, not just analysis.", RED),
]
W, H, GX, GY = Inches(3.5), Inches(2.62), Inches(0.2), Inches(0.22)
x0, y0 = Inches(CX), Inches(1.3)
for i, (t, b, f, col) in enumerate(cards):
    x = x0 + (i % 3) * (W + GX)
    y = y0 + (i // 3) * (H + GY)
    card(s, x, y, W, H, t, [
        (b, 11.5, False, BODY, PP_ALIGN.LEFT, 8),
        ("▸  " + f, 10.5, True, col, PP_ALIGN.LEFT, 2),
    ], accent=col)

# ================= SLIDE 6: MAPPING =================
s = content_slide("Mapping to Lectures & Labs", 1, "Full course coverage")
table(s, [
    ["Course material", "Concept", "Where it appears in our project"],
    ["Lecture 1 – Security Concepts", "Threat agents, attack surfaces,\nactive vs passive attacks, accountability", "Deception countermeasure; audit trail;\nCLOSED prevent→detect→respond loop"],
    ["Lecture 2 – Authentication", "Password guessing, dictionary attacks,\nMFA, dynamic biometrics", "SSH/HTTP brute-force capture; credential\nanalysis; keystroke-rhythm attacker profiling"],
    ["Lecture 3 – Malicious Software", "Malware types, bots, propagation,\nsandbox analysis, behavior blocking", "Payload capture + quarantine + analysis;\nsandboxed VM; bot-session classification"],
    ["Lecture 4 – DoS Attacks", "Flooding, Slowloris, botnets,\ndetection & filtering", "Slowloris/SYN-flood sessions; rate features;\nautomatic rate-limit response"],
    ["Labs 0–4", "VM network, recon, Burp Suite,\nLinux ACLs, Metasploit/Wireshark", "Same topology & tools extended into a\nfull capture → analyze → respond pipeline"],
    ["Beyond the course", "—", "LLM-adaptive deception, SHAP XAI,\nMITRE ATT&CK, wild-data evaluation"],
], CX, 1.3, CW, 5.4, col_widths=[2.9, 3.9, 4.15], fsize=11.5)

# ================= SLIDE 7: ARCHITECTURE =================
s = content_slide("System Architecture", 2, "Inside the lab virtual network")
card(s, Inches(CX), Inches(1.35), Inches(3.4), Inches(2.2), "KALI VM — attacker", [
    ("nmap / masscan — recon", 12, False, BODY, PP_ALIGN.LEFT, 3),
    ("Hydra / Burp — brute force", 12, False, BODY, PP_ALIGN.LEFT, 3),
    ("msfvenom / Slowloris / hping3", 12, False, BODY, PP_ALIGN.LEFT, 3),
    ("+ simulated wild mix (held out)", 12, True, TEAL, PP_ALIGN.LEFT, 3),
], accent=TEAL)
card(s, Inches(5.5), Inches(1.35), Inches(3.4), Inches(2.2), "HONEYPOT VM — decoy", [
    ("Fake SSH / FTP / HTTP services", 12, False, BODY, PP_ALIGN.LEFT, 3),
    ("LLM-adaptive shell (Ollama)", 12, False, BODY, PP_ALIGN.LEFT, 3),
    ("Keystroke timing + payload capture", 12, False, BODY, PP_ALIGN.LEFT, 3),
    ("JSON session logger → logs/", 12, True, ACCENT, PP_ALIGN.LEFT, 3),
], accent=NAVYC)
card(s, Inches(9.05), Inches(1.35), Inches(3.45), Inches(2.2), "ANALYSIS — host/VM", [
    ("Features → scikit-learn + SHAP", 12, False, BODY, PP_ALIGN.LEFT, 3),
    ("ATT&CK tags • IOC export", 12, False, BODY, PP_ALIGN.LEFT, 3),
    ("Dashboard + response engine", 12, False, BODY, PP_ALIGN.LEFT, 3),
    ("verdicts feed back to honeypot", 11.5, True, TEAL, PP_ALIGN.LEFT, 3),
], accent=GREEN)
arrow(s, Inches(5.12), Inches(2.15))
arrow(s, Inches(8.67), Inches(2.15))
textbox(s, Inches(CX), Inches(3.8), Inches(CW), Inches(0.45),
        [("VirtualBox internal network “lab”  —  e.g. 192.168.56.0/24   (attacker .10 / honeypot .20)",
          13, True, TEAL, PP_ALIGN.CENTER)])
rect(s, Inches(CX), Inches(4.4), Inches(CW), Inches(2.0), PANEL, line=BORDER, rounded=True)
textbox(s, Inches(2.2), Inches(4.55), Inches(10.5), Inches(1.75),
        [("KEY DESIGN POINTS", 11.5, True, ACCENT, PP_ALIGN.LEFT, 8),
         ("•  Everything in Python — full control over logging & response; no black-box tools.", 12.5, False, BODY, PP_ALIGN.LEFT, 5),
         ("•  Feedback loop: ML verdict → tar-pit / block rule applied live on the honeypot.", 12.5, False, BODY, PP_ALIGN.LEFT, 5),
         ("•  Dev host listens on 2222/2121/8080; dashboard on 5000 (remap to 22/21/80 in the VM).", 12.5, False, BODY, PP_ALIGN.LEFT, 5),
         ("•  All lab attack traffic stays inside the internal net — zero risk to real systems.", 12.5, False, BODY, PP_ALIGN.LEFT, 5)])

# ================= SLIDE 8: HONEYPOT DESIGN =================
s = content_slide("Honeypot Component — Design", 2, "What we built", stage=1)
table(s, [
    ["Emulated service", "Attacker sees", "We log"],
    ["SSH (22 / 2222)", "OpenSSH banner, login prompt, LLM-driven\nfake shell (Ollama + canned fallback)", "Credentials, commands, keystroke timing,\nduration, download attempts"],
    ["FTP (21 / 2121)", "vsftpd banner, USER/PASS login,\nfake listing, PASV/EPSV data channel", "Credentials, commands (RETR/STOR),\nfiles requested/uploaded"],
    ["HTTP login (80 / 8080)", "CMS-style login page,\nplausible 403/404 responses", "Credential pairs, user-agent,\nprobed paths, POST bodies"],
    ["Payload drop", "wget/curl/uploads appear to succeed", "File quarantined → SHA-256, strings,\noptional VirusTotal lookup"],
    ["Slowloris bait", "Web server accepts connections slowly", "Connection-holding patterns, rates"],
], CX, 1.3, CW, 3.85, col_widths=[2.1, 4.6, 4.25], fsize=12.5)
bullets(s, [
    "Every session → one JSON record: src IP/port, timestamps, keystroke deltas, all I/O (schema.md).",
    "LLM shell holds session context → coherent fake state; SSH accepts on the 3rd attempt to keep attackers engaged.",
], y=5.4, size=13)

# ================= SLIDE 9: SCENARIOS =================
s = content_slide("Attack Scenarios → Labeled Dataset", 3, "How we generate ground truth", stage=0)
table(s, [
    ["Attack scenario", "Tool (from labs)", "Session label", "Lecture ref."],
    ["Port & service scanning", "nmap -sV, masscan", "recon", "Lab 1 / L1"],
    ["SSH brute force", "Hydra + rockyou.txt", "brute_force_ssh", "Lab 1–2 / L2"],
    ["Web login brute force", "Burp Intruder / custom script", "brute_force_http", "Lab 2 / L2"],
    ["Directory brute-forcing", "gobuster / dirb", "web_recon", "Lab 1 / L1"],
    ["Malware upload attempt", "msfvenom payload via wget/curl", "malware_delivery", "Lab 4 / L3"],
    ["Slowloris / SYN flood", "slowloris script / hping3", "dos_attempt", "L4"],
    ["Manual “human” session", "Interactive typing, exploration", "human_intruder", "L1 / L3"],
    ["Normal baseline", "Benign scripted logins by us", "benign", "—"],
    ["Simulated internet mix", "simulator 'wild' mode (held out)", "wild / unlabeled", "validation"],
], CX, 1.3, CW, 5.0, col_widths=[3.2, 3.2, 2.4, 2.15], fsize=12.5)
textbox(s, Inches(CX), Inches(6.45), Inches(CW), Inches(0.5),
        [("2,500 labeled sessions + 800 simulated wild sessions.  Classes intentionally overlap "
          "(low-and-slow brute force ≈ human; typed malware drop ≈ human) for realistic, non-trivial data.",
          12, False, MUTED, PP_ALIGN.CENTER)])

# ================= SLIDE 10: FEATURES =================
s = content_slide("Session Features (ML Input)", 3, "What the model sees", stage=2)
table(s, [
    ["Category", "Example features"],
    ["Timing", "duration_s, hour_of_day, events_per_sec, n_connections"],
    ["Credentials", "n_creds, unique users/passes, pw_entropy_mean, pw_common_ratio, user_eq_pass, sql_inject_hint"],
    ["Commands", "n_commands, cmd_diversity, n_recon/fs/download/persist_cmds, tool_hint_hits"],
    ["Behavioral", "ks_n_events, ks_flight_mean, ks_flight_std, ks_paste_ratio"],
    ["Engagement", "n_uploads, banner_grabbed"],
    ["Network / Content", "n_http_reqs, unique_paths, juicy_path_hits, tool_ua_hit, pct_404, svc_ssh/ftp/http, src_port"],
], CX, 1.3, CW, 4.1, col_widths=[2.1, 8.85], fsize=12.5)
bullets(s, [
    "~36 features, fully automated: logs/*.jsonl → pandas DataFrame → sklearn pipeline (ml/features.py).",
    "Keystroke flight/paste features are the human-vs-script discriminator (Lecture 2, inverted).",
], y=5.7, size=13)

# ================= SLIDE 11: ML =================
s = content_slide("Machine Learning Component", 4, "Three ML tasks", stage=2)
card(s, Inches(CX), Inches(1.35), Inches(3.5), Inches(3.5), "1 · CLASSIFICATION", [
    ("“What attack is this?”", 13, True, TEAL, PP_ALIGN.LEFT, 8),
    ("Random Forest / Gradient Boosting on session features:", 12, False, BODY, PP_ALIGN.LEFT, 5),
    ("recon, brute_force, web_recon,", 11.5, False, MUTED, PP_ALIGN.LEFT, 3),
    ("malware, dos, human, benign", 11.5, False, MUTED, PP_ALIGN.LEFT, 10),
    ("Metric: F1 + SHAP explains labels", 12, True, TXT, PP_ALIGN.LEFT, 3),
], accent=NAVYC)
card(s, Inches(5.65), Inches(1.35), Inches(3.5), Inches(3.5), "2 · CLUSTERING", [
    ("“Who is attacking?”", 13, True, TEAL, PP_ALIGN.LEFT, 8),
    ("K-Means / DBSCAN group sessions into attacker profiles:", 12, False, BODY, PP_ALIGN.LEFT, 5),
    ("bot vs script vs human (keystroke", 11.5, False, MUTED, PP_ALIGN.LEFT, 3),
    ("rhythm), credential strategy, tools", 11.5, False, MUTED, PP_ALIGN.LEFT, 10),
    ("Metric: silhouette + inspection", 12, True, TXT, PP_ALIGN.LEFT, 3),
], accent=NAVYC)
card(s, Inches(9.35), Inches(1.35), Inches(3.5), Inches(3.5), "3 · ANOMALY DETECTION", [
    ("“Is this behavior new?”", 13, True, TEAL, PP_ALIGN.LEFT, 8),
    ("Isolation Forest flags out-of-distribution sessions; held-out class simulates a novel attack:", 12, False, BODY, PP_ALIGN.LEFT, 5),
    ("novel tools, weird timing, odd cmds", 11.5, False, MUTED, PP_ALIGN.LEFT, 10),
    ("Metric: precision@k on held-out", 12, True, TXT, PP_ALIGN.LEFT, 3),
], accent=NAVYC)
rect(s, Inches(CX), Inches(5.15), Inches(CW), Inches(1.4), PANEL, line=BORDER, rounded=True)
textbox(s, Inches(2.2), Inches(5.3), Inches(10.5), Inches(1.15),
        [("PLUS", 11.5, True, ACCENT, PP_ALIGN.LEFT, 7),
         ("•  Every session gets a MITRE ATT&CK tactic tag + IOC entry — SOC-grade artifacts.", 12.5, False, BODY, PP_ALIGN.LEFT, 5),
         ("•  The fitted Isolation Forest is persisted in model.joblib and used live by the predictor.", 12.5, False, BODY, PP_ALIGN.LEFT, 5)])

# ================= SLIDE 12: RESPONSE LOOP =================
s = content_slide("Self-Defending Response Loop", 4, "Detection → action", stage=3)
flow_box(s, Inches(1.98), Inches(1.5), Inches(2.55), Inches(1.7),
         "SESSION", "live JSON\nevent stream", TEAL)
arrow(s, Inches(4.56), Inches(1.95))
flow_box(s, Inches(4.88), Inches(1.5), Inches(2.55), Inches(1.7),
         "ML VERDICT", "label + confidence\n+ anomaly flag", ACCENT)
arrow(s, Inches(7.46), Inches(1.95))
flow_box(s, Inches(7.78), Inches(1.5), Inches(2.55), Inches(1.7),
         "ACTION", "tar-pit / rate-limit\nblock rule / alert", NAVYC)
arrow(s, Inches(10.36), Inches(1.95))
flow_box(s, Inches(10.68), Inches(1.5), Inches(2.55), Inches(1.7),
         "EVIDENCE", "ATT&CK tag\nIOC entry\nSHAP reason", GREEN)
table(s, [
    ["Detected", "Automated response"],
    ["brute_force", "Tar-pit: delay = min(8.0, 0.4 × 1.8^flags) s — wastes the attacker's time"],
    ["dos_attempt", "Rate-limit + block(ip) + generated firewall rule (iptables/netsh) + IOC"],
    ["malware_delivery", "Payload quarantined → SHA-256 + strings + optional VirusTotal; IOC"],
    ["recon / web_recon", "Watchlist IOC: correlate with later sessions — flag a returning attacker"],
], CX, 3.55, CW, 2.5, col_widths=[2.6, 8.35], fsize=12.5)
textbox(s, Inches(CX), Inches(6.4), Inches(CW), Inches(0.5),
        [("Closes the Lecture 1 countermeasure loop:  prevent → detect → respond → recover.",
          14, True, TEAL, PP_ALIGN.CENTER)])

# ================= SLIDE 13: RESULTS — CLASSIFICATION =================
s = content_slide("Results — Attack Classification", 5, "Held-out evaluation", stage=2)
metric_card(s, Inches(CX), Inches(1.3), Inches(3.5), Inches(1.25),
            f"{M['test_accuracy']:.1%}", "TEST ACCURACY", GREEN)
metric_card(s, Inches(5.65), Inches(1.3), Inches(3.5), Inches(1.25),
            f"{M['test_f1_macro']:.3f}", "MACRO-F1  (target ≥ 0.85)", ACCENT)
metric_card(s, Inches(9.35), Inches(1.3), Inches(3.5), Inches(1.25),
            f"{M['candidates']['random_forest']['cv_f1_macro_mean']:.3f}", "5-FOLD CV MACRO-F1", TEAL)
rows = [["Class", "F1"]]
for c, v in sorted(PC.items(), key=lambda kv: -kv[1]):
    rows.append([c, f"{v:.3f}"])
table(s, rows, CX, 2.85, 4.55, 3.5, col_widths=[3.3, 1.25], fsize=11.5)
picture(s, "confusion_matrix.png", 6.85, 2.75, 5.95)
textbox(s, Inches(CX), Inches(6.55), Inches(CW), Inches(0.5),
        [("Hardest class: malware_delivery (typed drops overlap human intruders). Off-diagonal mass = "
          "genuine, designed class overlap — not labeling error.", 12, False, MUTED, PP_ALIGN.CENTER)])

# ================= SLIDE 14: RESULTS — SHAP + CLUSTERING =================
s = content_slide("Results — Explainability & Attacker Profiles", 5, "SHAP + clustering", stage=2)
picture(s, "shap_summary.png", 1.95, 1.45, 5.7)
textbox(s, Inches(1.95), Inches(6.35), Inches(5.7), Inches(0.5),
        [("Global mean |SHAP| — every verdict is auditable; top-3 reasons shown live.",
          11.5, False, MUTED, PP_ALIGN.CENTER)])
card(s, Inches(7.95), Inches(1.4), Inches(4.95), Inches(2.35), "CLUSTERING", [
    (f"K-Means  k={CL['kmeans_k']}   silhouette {CL['silhouette']:.3f}", 13, True, TXT, PP_ALIGN.LEFT, 6),
    (f"DBSCAN  eps={CL['dbscan'].get('eps')}   {CL['dbscan'].get('n_clusters')} clusters", 12.5, False, BODY, PP_ALIGN.LEFT, 4),
    (f"   noise {CL['dbscan'].get('noise_frac', 0):.0%}   silhouette {CL['dbscan'].get('silhouette', 0):.3f}", 12.5, False, BODY, PP_ALIGN.LEFT, 8),
    ("DBSCAN finds finer structure but fragments +", 11.5, False, MUTED, PP_ALIGN.LEFT, 3),
    ("labels outliers; K-Means gives cleaner profiles.", 11.5, False, MUTED, PP_ALIGN.LEFT, 3),
], accent=NAVYC)
card(s, Inches(7.95), Inches(3.95), Inches(4.95), Inches(2.55), "ATTACKER PROFILES", [
    ("•  credential-stuffer (bot)", 12.5, False, BODY, PP_ALIGN.LEFT, 5),
    ("•  web scanner", 12.5, False, BODY, PP_ALIGN.LEFT, 5),
    ("•  scripted intruder (pastes commands)", 12.5, False, BODY, PP_ALIGN.LEFT, 5),
    ("•  human operator (slow, typed keystrokes)", 12.5, False, BODY, PP_ALIGN.LEFT, 5),
    ("•  probe / bot", 12.5, False, BODY, PP_ALIGN.LEFT, 5),
    ("Keystroke rhythm separates human from script.", 11.5, True, TEAL, PP_ALIGN.LEFT, 3),
], accent=ACCENT)

# ================= SLIDE 15: RESULTS — ANOMALY / ATT&CK / WILD =================
s = content_slide("Results — Anomaly, ATT&CK & Generalization", 5, "Beyond classification", stage=2)
card(s, Inches(CX), Inches(1.35), Inches(3.5), Inches(3.4), "ANOMALY DETECTION", [
    ("Held-out class = malware_delivery", 12, True, TEAL, PP_ALIGN.LEFT, 8),
    (f"Novel flagged:  {AN['novel_flag_rate']:.1%}", 14, True, TXT, PP_ALIGN.LEFT, 5),
    (f"Known flagged:  {AN['known_flag_rate']:.1%}", 13, False, BODY, PP_ALIGN.LEFT, 8),
    (f"precision@k (k={AN['k']}):  {AN['precision_at_k']:.3f}", 13, True, ACCENT, PP_ALIGN.LEFT, 8),
    ("Surfaces unseen behavior well above", 11.5, False, MUTED, PP_ALIGN.LEFT, 3),
    ("chance; overlap keeps it honest.", 11.5, False, MUTED, PP_ALIGN.LEFT, 3),
], accent=NAVYC)
card(s, Inches(5.65), Inches(1.35), Inches(3.5), Inches(3.4), "ATT&CK TAGGING", [
    (f"{M['attck']['sessions_tagged']:,} sessions tagged", 12.5, True, TEAL, PP_ALIGN.LEFT, 8),
    ("Top tactics observed:", 12, False, BODY, PP_ALIGN.LEFT, 5),
    ("Initial Access · Credential Access", 11.5, False, MUTED, PP_ALIGN.LEFT, 3),
    ("Discovery · Reconnaissance", 11.5, False, MUTED, PP_ALIGN.LEFT, 3),
    ("Execution · Impact", 11.5, False, MUTED, PP_ALIGN.LEFT, 3),
    ("Persistence · Exfiltration", 11.5, False, MUTED, PP_ALIGN.LEFT, 8),
    ("SOC-standard tactic vocabulary.", 11.5, True, TXT, PP_ALIGN.LEFT, 3),
], accent=NAVYC)
card(s, Inches(9.35), Inches(1.35), Inches(3.5), Inches(3.4), "LAB → WILD", [
    (f"{WE['n_wild']} simulated wild sessions", 12.5, True, TEAL, PP_ALIGN.LEFT, 8),
    (f"Rule agreement:  {WE['rule_agreement']:.1%}", 14, True, ACCENT, PP_ALIGN.LEFT, 8),
    ("Predicted mix:", 12, False, BODY, PP_ALIGN.LEFT, 4),
    ("brute_force_ssh ~58%", 11.5, False, MUTED, PP_ALIGN.LEFT, 3),
    ("recon ~25% · web_recon ~15%", 11.5, False, MUTED, PP_ALIGN.LEFT, 8),
    ("Domain-shift stress test (simulated,", 11.5, False, MUTED, PP_ALIGN.LEFT, 3),
    ("not a real-VPS capture).", 11.5, False, MUTED, PP_ALIGN.LEFT, 3),
], accent=NAVYC)
textbox(s, Inches(CX), Inches(5.1), Inches(CW), Inches(1.4),
        [("Honesty note:  training data is synthetic; the 'wild' set is a realistic simulation, not a "
          "live public-VPS capture; pcaps are scapy reconstructions of logged exchanges. These "
          "limitations are stated in the report (§12) and are the main future-work items.",
          13, False, BODY, PP_ALIGN.LEFT, 6)])

# ================= SLIDE 16: LIVE DEMO =================
s = content_slide("Live Demo — Detection → Response", 5, "What you can run", stage=3)
flow_box(s, Inches(1.98), Inches(1.45), Inches(2.5), Inches(1.6),
         "1 · ATTACK", "gui.py button or\nKali / simulator live", TEAL)
arrow(s, Inches(4.5), Inches(1.85))
flow_box(s, Inches(4.82), Inches(1.45), Inches(2.5), Inches(1.6),
         "2 · CAPTURE", "honeypot logs\nsession JSONL", NAVYC)
arrow(s, Inches(7.34), Inches(1.85))
flow_box(s, Inches(7.66), Inches(1.45), Inches(2.5), Inches(1.6),
         "3 · VERDICT", "label + SHAP\n+ ATT&CK + anomaly", ACCENT)
arrow(s, Inches(10.18), Inches(1.85))
flow_box(s, Inches(10.5), Inches(1.45), Inches(2.5), Inches(1.6),
         "4 · RESPOND", "tar-pit / block\nIOC + dashboard", GREEN)
card(s, Inches(CX), Inches(3.35), Inches(5.3), Inches(3.1), "TAR-PIT IN ACTION", [
    ("A repeat brute-forcer's per-reply delay grows:", 12.5, False, BODY, PP_ALIGN.LEFT, 6),
    ("0.40 → 0.72 → 1.30 → 2.33 → 4.20 → 7.56 → 8.0 s", 13.5, True, ACCENT, PP_ALIGN.LEFT, 8),
    ("•  Every attempt still logged (richer capture)", 12, False, BODY, PP_ALIGN.LEFT, 4),
    ("•  DoS source blocked + firewall rule exported", 12, False, BODY, PP_ALIGN.LEFT, 4),
    ("•  Verdict + reason + action on dashboard < 5 s", 12, False, BODY, PP_ALIGN.LEFT, 4),
], accent=GREEN)
card(s, Inches(7.4), Inches(3.35), Inches(5.3), Inches(3.1), "RUN IT", [
    ("python run_demo.py prep   # data + train", 12.5, True, TXT, PP_ALIGN.LEFT, 6),
    ("python run_demo.py demo   # stack + attacks", 12.5, True, TXT, PP_ALIGN.LEFT, 6),
    ("python gui.py             # desktop console", 12.5, True, TXT, PP_ALIGN.LEFT, 8),
    ("Dashboard:  http://localhost:5000", 12.5, False, TEAL, PP_ALIGN.LEFT, 6),
    ("Pick services, fire recon / dir-bust / HTTP", 11.5, False, MUTED, PP_ALIGN.LEFT, 3),
    ("brute / Slowloris / full wave — no Kali needed.", 11.5, False, MUTED, PP_ALIGN.LEFT, 3),
], accent=NAVYC)

# ================= SLIDE 17: DELIVERABLES =================
s = content_slide("Deliverables & Evaluation", 6, "What we hand in")
card(s, Inches(CX), Inches(1.35), Inches(5.3), Inches(5.15), "DELIVERED", [
    ("•  Honeypot codebase: fake services + LLM-adaptive", 13, False, BODY, PP_ALIGN.LEFT, 4),
    ("    shell + keystroke-aware JSON logger", 13, False, BODY, PP_ALIGN.LEFT, 8),
    ("•  2,500 labeled + 800 simulated wild sessions", 13, False, BODY, PP_ALIGN.LEFT, 4),
    ("    + reconstructed reference pcaps", 13, False, BODY, PP_ALIGN.LEFT, 8),
    ("•  Executed ML notebooks: classification + SHAP,", 13, False, BODY, PP_ALIGN.LEFT, 4),
    ("    clustering, anomaly, ATT&CK mapping", 13, False, BODY, PP_ALIGN.LEFT, 8),
    ("•  Response engine: tar-pit, blocklist / IOC export", 13, False, BODY, PP_ALIGN.LEFT, 8),
    ("•  Live dashboard + desktop console (gui.py)", 13, False, BODY, PP_ALIGN.LEFT, 8),
    ("•  Final report + slides + clean repo (LICENSE,", 13, False, BODY, PP_ALIGN.LEFT, 4),
    ("    .gitignore, schema.md, tests)", 13, False, BODY, PP_ALIGN.LEFT, 4),
], accent=NAVYC)
card(s, Inches(7.4), Inches(1.35), Inches(5.3), Inches(5.15), "EVALUATION — ACHIEVED", [
    (f"•  Classifier macro-F1 {M['test_f1_macro']:.3f} ≥ 0.85 target;", 13, False, BODY, PP_ALIGN.LEFT, 4),
    ("    per-class F1 + confusion matrix reported", 13, False, BODY, PP_ALIGN.LEFT, 8),
    (f"•  Anomaly precision@k {AN['precision_at_k']:.3f} on held-out class", 13, False, BODY, PP_ALIGN.LEFT, 8),
    (f"•  Lab→wild rule agreement {WE['rule_agreement']:.1%} (simulated)", 13, False, BODY, PP_ALIGN.LEFT, 8),
    ("•  Response loop: brute-force tar-pitted,", 13, False, BODY, PP_ALIGN.LEFT, 4),
    ("    DoS blocked + rule exported", 13, False, BODY, PP_ALIGN.LEFT, 8),
    ("•  Live demo: attack → label + SHAP reason", 13, False, BODY, PP_ALIGN.LEFT, 4),
    ("    on the dashboard within seconds", 13, False, BODY, PP_ALIGN.LEFT, 8),
    ("•  pytest green; reproducible via run_demo prep", 13, False, BODY, PP_ALIGN.LEFT, 4),
], accent=TEAL)

# ================= SLIDE 18: TIMELINE =================
s = content_slide("Timeline (as executed)", 6, "~6 weeks")
table(s, [
    ["Phase", "Weeks", "Milestone", "Status"],
    ["1 · Environment & honeypot core", "W1–W2", "VM net up; SSH+FTP+HTTP services + logger", "Done"],
    ["2 · LLM shell & attack toolkit", "W2–W3", "Adaptive shell live; 8 scenarios scripted", "Done"],
    ["3 · ML pipeline", "W3–W4", "Classifier + SHAP, clustering, anomaly; ATT&CK", "Done"],
    ["4 · Response & dashboard", "W5", "Tar-pit/blocklist live; wild-vs-lab eval", "Done"],
    ["5 · Report, demo & polish", "W6", "Final report, slides, notebooks, clean repo", "Done"],
], CX, 1.35, CW, 3.6, col_widths=[3.9, 1.2, 4.6, 1.25], fsize=13)
textbox(s, Inches(CX), Inches(5.4), Inches(CW), Inches(0.8),
        [("If the LLM shell is offline, canned responses keep the pipeline working. "
          "A real-VPS wild capture is left as future work.",
          12.5, False, MUTED, PP_ALIGN.CENTER)])

# ================= SLIDE 19: WORKLOAD =================
s = content_slide("Workload Plan — Overview", 6, "Equal share by stage")
table(s, [
    ["Member", "Role", "Owns", "Shared duties"],
    ["Adham Sobhy", "Honeypot Developer", "Fake services + LLM-adaptive shell,\nkeystroke-aware logger, virtual fs", "Attacks vs own honeypot;\ndemo co-lead"],
    ["Mohamed Maged", "Network & Attack Engineer", "VM net, attack scripts,\nlab + simulated wild datasets", "Honeypot realism feedback"],
    ["Yassin Sameh", "ML Engineer", "Features, classifier + SHAP, clustering,\nanomaly, ATT&CK map, wild-vs-lab eval", "Log schema with Adham"],
    ["Member 4 (TBD)", "Platform & Docs Lead", "Response engine, dashboard,\nreport, slides, integration & tests", "Covered by the team\nthis submission"],
], CX, 1.35, CW, 3.7, col_widths=[1.6, 2.7, 4.35, 2.3], fsize=12)
textbox(s, Inches(CX), Inches(5.5), Inches(CW), Inches(1.0),
        [("Each member owns one pipeline stage end-to-end + shared duties. The fourth seat remains "
          "open on the official form; its duties were absorbed so the project is delivered complete.",
          12.5, False, MUTED, PP_ALIGN.CENTER)])

# ================= SLIDE 20: RISKS & LIMITATIONS =================
s = content_slide("Risks, Limitations & Future Work", 7, "Honest assessment")
table(s, [
    ["Risk / limitation", "Mitigation / future work"],
    ["LLM too slow / resource heavy", "Small Ollama model; canned-response fallback — logging & pipeline unaffected offline"],
    ["Synthetic training data", "Modeled on lecture/lab distributions; absolute numbers describe this distribution"],
    ["Wild set is simulated, not a VPS capture", "Future work: deploy identical image on a real VPS and re-run the study"],
    ["pcaps are reconstructions", "Future work: live Wireshark captures from the lab network"],
    ["Intentional class overlap caps F1", "Realistic ambiguity (malware vs human); reported honestly, not hidden"],
    ["Fourth member unconfirmed", "Roles self-contained; duties absorbed by the team — noted for the doctor"],
], CX, 1.4, CW, 4.6, col_widths=[4.0, 6.95], fsize=12.5)

# ================= SLIDE 21: CLOSE =================
s = prs.slides.add_slide(BLANK)
rect(s, 0, 0, SW, SH, BG)
rect(s, 0, Inches(6.85), SW, Pt(3), ACCENT)
rect(s, Inches(0.9), Inches(2.35), Inches(0.13), Inches(1.15), ACCENT)
textbox(s, Inches(1.15), Inches(2.3), Inches(11.5), Inches(1.2),
        [("Thank you", 48, True, TXT)])
textbox(s, Inches(1.15), Inches(3.55), Inches(11.5), Inches(1.6),
        [("AI-Powered Honeypot in a Virtual Network", 22, False, ACCENT),
         ("Deceives with AI   ·   Explains with ML   ·   Responds by itself", 16, False, BODY),
         ("Built on Lectures 1–4  &  Labs 0–4   —   working demo + honest evaluation", 13, False, MUTED),
         ("Questions?", 16, True, TXT)])
textbox(s, Inches(11.9), Inches(7.0), Inches(1.2), Inches(0.3),
        [(f"{_page[0] + 1:02d}", 10, False, MUTED, PP_ALIGN.RIGHT)])

out = os.path.join(ROOT, "AI_Honeypot_Final_Presentation.pptx")
try:
    prs.save(out)
except PermissionError:
    out = out.replace(".pptx", "_DARK.pptx")
    prs.save(out)
print("Saved FINAL presentation:", len(prs.slides._sldIdLst), "slides ->", os.path.basename(out))