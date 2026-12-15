"""Turn the Markdown sources into the PDFs the team reads.

Run from the repository root:
    .venv\\Scripts\\python.exe 04_Documents\\_source\\build_pdfs.py

Needs the `markdown` package and Microsoft Edge (used headless to print PDFs).
Edit the .md files in this folder, then run this script again.
"""
import html
import re
import subprocess
import sys
import tempfile
from pathlib import Path

import markdown

SOURCE = Path(__file__).resolve().parent
ROOT = SOURCE.parent.parent

# source file -> PDF output (relative to the repository root)
DOCUMENTS = {
    "01-course-requirements-analysis.md": "04_Documents/01-Course-Requirements-Analysis.pdf",
    "02-project-proposal.md": "04_Documents/02-Project-Proposal.pdf",
    "04-design-direction.md": "04_Documents/04-Design-Direction.pdf",
    "05-project-map.md": "04_Documents/05-Project-Map.pdf",
    "security-plan.md": "03_Security/Security-Plan.pdf",
    "steps/step-01-base.md": "04_Documents/steps/Step-01-Base.pdf",
    "steps/step-02-accounts.md": "04_Documents/steps/Step-02-Accounts.pdf",
    "steps/step-03-exams.md": "04_Documents/steps/Step-03-Exams.pdf",
    "steps/step-04-files.md": "04_Documents/steps/Step-04-Files.pdf",
    "steps/step-05-web.md": "04_Documents/steps/Step-05-Web.pdf",
    "steps/step-06-memory.md": "04_Documents/steps/Step-06-Memory.pdf",
    "threat-model.md": "03_Security/Threat-Model.pdf",
    "team-split.md": "03_Security/Lecture-Checklist-and-Team-Split.pdf",
}
# Private notes: built only if present on this machine (never on GitHub).
LOCAL_ONLY = {ROOT / "07_Notes/eXamina-chat.md": ROOT / "07_Notes/eXamina-chat.pdf"}

EDGE_PATHS = [
    Path(r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"),
    Path(r"C:\Program Files\Microsoft\Edge\Application\msedge.exe"),
]

CSS = """
@page { size: A4; margin: 18mm 16mm; }
body { font-family: 'Segoe UI', Tahoma, Arial, sans-serif; font-size: 10.5pt; line-height: 1.55; color: #14213d; }
h1 { font-size: 21pt; color: #0B1F3A; border-bottom: 3px solid #1E56C8; padding-bottom: 6px; }
h2 { font-size: 15pt; color: #1E56C8; margin-top: 22px; break-after: avoid; }
h3 { font-size: 12pt; color: #0B1F3A; margin-top: 16px; break-after: avoid; }
h4 { font-size: 11pt; break-after: avoid; }
p, li, td, th, h1, h2, h3, h4, blockquote { unicode-bidi: plaintext; text-align: start; }
html[dir=rtl] :is(p, li, td, th, h1, h2, h3, h4, blockquote) { unicode-bidi: isolate; text-align: right; }
table { border-collapse: collapse; width: 100%; margin: 10px 0; font-size: 9.5pt; break-inside: auto; }
tr { break-inside: avoid; }
th { background: #0B1F3A; color: #fff; }
th, td { border: 1px solid #c9d3e6; padding: 5px 7px; vertical-align: top; }
tr:nth-child(even) td { background: #f4f7fc; }
code { font-family: Consolas, monospace; font-size: 9pt; background: #eef2f9; padding: 1px 4px; border-radius: 3px; }
pre { background: #0B1F3A; color: #e8eefc; padding: 10px 12px; border-radius: 6px; white-space: pre-wrap; direction: ltr; text-align: left; }
pre code { background: none; color: inherit; padding: 0; }
html[dir=rtl] blockquote { border-left: 0; border-right: 4px solid #1E56C8; }
blockquote { border-left: 4px solid #1E56C8; margin: 10px 0; padding: 4px 12px; background: #f4f7fc; }
hr { border: 0; border-top: 1px solid #c9d3e6; margin: 18px 0; }
"""


def find_edge() -> Path:
    for path in EDGE_PATHS:
        if path.exists():
            return path
    sys.exit("Microsoft Edge was not found; it is needed to print the PDFs.")


LIST_ITEM = re.compile(r"^\s*([-*]|\d+\.)\s")


def _blank_line_before_lists(text: str) -> str:
    """Python-Markdown needs an empty line before a list; GitHub does not. Add it."""
    out, prev, in_code = [], "", False
    for line in text.splitlines():
        if line.lstrip().startswith("```"):
            in_code = not in_code
        if (not in_code and LIST_ITEM.match(line) and prev.strip()
                and not LIST_ITEM.match(prev) and not prev.lstrip().startswith("|")):
            out.append("")
        out.append(line)
        prev = line
    return "\n".join(out)


def _is_mostly_arabic(text: str) -> bool:
    arabic = sum(1 for ch in text if "؀" <= ch <= "ۿ")
    latin = sum(1 for ch in text if ch.isascii() and ch.isalpha())
    return arabic > 0.3 * (arabic + latin)


def build(md_path: Path, pdf_path: Path, edge: Path, workdir: Path) -> None:
    text = md_path.read_text(encoding="utf-8")
    body = markdown.markdown(_blank_line_before_lists(text),
                             extensions=["tables", "fenced_code", "sane_lists"])
    title = html.escape(md_path.stem)
    direction = "rtl" if _is_mostly_arabic(text) else "ltr"
    page = (f'<!DOCTYPE html><html dir="{direction}"><head><meta charset="utf-8"><title>{title}</title>'
            f"<style>{CSS}</style></head><body>{body}</body></html>")
    html_file = workdir / (md_path.stem + ".html")
    html_file.write_text(page, encoding="utf-8")
    pdf_path.parent.mkdir(parents=True, exist_ok=True)
    # Argument list, no shell: file names can never be read as commands (Lecture 8).
    subprocess.run(
        [str(edge), "--headless=new", "--disable-gpu", "--no-pdf-header-footer",
         f"--user-data-dir={workdir / 'edge-profile'}",
         f"--print-to-pdf={pdf_path}", html_file.as_uri()],
        check=True, timeout=120, capture_output=True,
    )
    print(f"  {pdf_path.relative_to(ROOT)}")


def main() -> None:
    edge = find_edge()
    jobs = [(SOURCE / src, ROOT / out) for src, out in DOCUMENTS.items()]
    jobs += [(src, out) for src, out in LOCAL_ONLY.items() if src.exists()]
    print("Building PDFs:")
    with tempfile.TemporaryDirectory() as tmp:
        for md_path, pdf_path in jobs:
            build(md_path, pdf_path, edge, Path(tmp))


if __name__ == "__main__":
    main()
