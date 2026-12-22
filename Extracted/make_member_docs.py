# Convert TEAM_GUIDE/*.md -> *.docx (simple markdown -> Word)
import os, re
from docx import Document
from docx.shared import Pt

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = os.path.join(BASE, "TEAM_GUIDE")

def md_to_docx(md_path, docx_path):
    doc = Document()
    in_code = False
    for raw in open(md_path, encoding="utf-8"):
        line = raw.rstrip("\n")
        if line.strip().startswith("```"):
            in_code = not in_code
            continue
        if in_code:
            par = doc.add_paragraph()
            r = par.add_run(line if line else " ")
            r.font.name = "Consolas"; r.font.size = Pt(9)
            continue
        if not line.strip():
            continue
        if line.startswith("### "):
            doc.add_heading(line[4:], level=3)
        elif line.startswith("## "):
            doc.add_heading(line[3:], level=2)
        elif line.startswith("# "):
            doc.add_heading(line[2:], level=1)
        elif line.startswith("|"):
            # table row — collect handled simply: skip pipes formatting, render as text
            cells = [c.strip() for c in line.strip("|").split("|")]
            if all(set(c) <= set("-: ") for c in cells):
                continue
            par = doc.add_paragraph()
            for i, c in enumerate(cells):
                r = par.add_run(c + ("   |   " if i < len(cells)-1 else ""))
                if i == 0: r.bold = True
        elif line.startswith("- [ ]"):
            doc.add_paragraph(line[5:].strip(), style="List Bullet")
        elif line.startswith("- "):
            doc.add_paragraph(line[2:].strip(), style="List Bullet")
        elif re.match(r"^\d+\.\s", line):
            doc.add_paragraph(re.sub(r"^\d+\.\s", "", line), style="List Number")
        else:
            # inline **bold** and `code`
            par = doc.add_paragraph()
            for part in re.split(r"(\*\*[^*]+\*\*|`[^`]+`)", line):
                if part.startswith("**") and part.endswith("**"):
                    r = par.add_run(part[2:-2]); r.bold = True
                elif part.startswith("`") and part.endswith("`"):
                    r = par.add_run(part[1:-1]); r.font.name = "Consolas"; r.font.size = Pt(9.5)
                elif part:
                    par.add_run(part)
    doc.save(docx_path)
    print("saved", docx_path)

for name in ["ADHAM", "MAGED", "YASSIN", "YOUSSEF", "00_START_HERE"]:
    md_to_docx(os.path.join(SRC, name + ".md"), os.path.join(SRC, name + ".docx"))
