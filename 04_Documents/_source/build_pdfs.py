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

# Public documents (in the repository and the hand-in): source file -> PDF, relative to the repository root.
DOCUMENTS = {
    "technical-report.md": "04_Documents/Technical-Report.pdf",
    "security-testing-report.md": "04_Documents/Security-Testing-Report.pdf",
    "group-contributions.md": "04_Documents/Group-Contributions.pdf",
    "threat-model.md": "03_Security/Threat-Model.pdf",
    "input-sources.md": "03_Security/Input-Sources.pdf",
}
# Private working files (plans, Arabic study notes, team split): sources in 08_Private/_source,
# PDFs in 08_Private/docs. The folder is git-ignored, so these are built only on our own machine.
PRIVATE = ROOT / "08_Private"
PRIVATE_DOCUMENTS = {
    "00-start-here.md": "00-Start-Here.pdf",
    "00b-journey.md": "00b-Journey.pdf",
    "01-course-requirements-analysis.md": "01-Course-Requirements-Analysis.pdf",
    "02-project-proposal.md": "02-Project-Proposal.pdf",
    "04-design-direction.md": "04-Design-Direction.pdf",
    "05-project-map.md": "05-Project-Map.pdf",
    "security-plan.md": "Security-Plan.pdf",
    "team-split.md": "Lecture-Checklist-and-Team-Split.pdf",
    "steps/step-01-base.md": "steps/Step-01-Base.pdf",
    "steps/step-02-accounts.md": "steps/Step-02-Accounts.pdf",
    "steps/step-03-exams.md": "steps/Step-03-Exams.pdf",
    "steps/step-04-files.md": "steps/Step-04-Files.pdf",
    "steps/step-05-web.md": "steps/Step-05-Web.pdf",
    "steps/step-06-memory.md": "steps/Step-06-Memory.pdf",
}
LOCAL_ONLY = {ROOT / "07_Notes/eXamina-chat.md": ROOT / "07_Notes/eXamina-chat.pdf"}
LOCAL_ONLY.update({PRIVATE / "_source" / src: PRIVATE / "docs" / out for src, out in PRIVATE_DOCUMENTS.items()})

# Chrome first: Edge prints nothing while it is half-way through an update.
EDGE_PATHS = [
    Path(r"C:\Program Files\Google\Chrome\Application\chrome.exe"),
    Path(r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"),
    Path(r"C:\Program Files\Microsoft\Edge\Application\msedge.exe"),
]

CSS = """
td code { word-break: break-word; font-size: 0.92em; }
img { max-width: 100%; max-height: 118mm; display: block; margin: 6px auto 14px; border: 1px solid #d0d7e2; border-radius: 6px; }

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
    sys.exit("Neither Chrome nor Edge was found; one is needed to print the PDFs.")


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


INCLUDE = re.compile(r"^<!-- include: ([A-Za-z0-9_./-]+\.md) -->$", re.M)


def _with_includes(text: str) -> str:
    """Replace <!-- include: generated/x.md --> with that file (only inside this folder)."""
    def insert(match):
        path = (SOURCE / match.group(1)).resolve()
        if SOURCE not in path.parents:
            sys.exit(f"include outside the source folder refused: {match.group(1)}")
        return path.read_text(encoding="utf-8")
    return INCLUDE.sub(insert, text)


CODE = re.compile(r"^<!-- code: ([A-Za-z0-9_./-]+\.(?:py|c|sql))::([A-Za-z0-9_]+) -->$", re.M)


def _source_of(path: Path, name: str) -> tuple[str, int]:
    """The exact source of a function, class or constant in a Python file (or a C function)."""
    import ast
    text = path.read_text(encoding="utf-8")
    if path.suffix == ".py":
        for node in ast.walk(ast.parse(text)):
            names = [node.name] if isinstance(node, (ast.FunctionDef, ast.ClassDef)) else \
                    [t.id for t in getattr(node, "targets", []) if isinstance(t, ast.Name)]
            if name in names:
                start = min([d.lineno for d in getattr(node, "decorator_list", [])] + [node.lineno])
                lines = text.splitlines()[start - 1:node.end_lineno]
                return "\n".join(lines), start
    else:   # C or SQL: from the line that names it to the first line that closes the block
        lines = text.splitlines()
        for i, line in enumerate(lines):
            if re.search(rf"\b{name}\b", line) and ("(" in line or "TABLE" in line):
                for j in range(i, len(lines)):
                    if lines[j].startswith("}") or lines[j].startswith(");"):
                        return "\n".join(lines[i:j + 1]), i + 1
    sys.exit(f"code reference not found: {path}::{name}")


def _with_code(text: str) -> str:
    """Replace <!-- code: path::name --> with the real source, so the report never drifts from the code."""
    def insert(match):
        path = (ROOT / match.group(1)).resolve()
        if ROOT not in path.parents:
            sys.exit(f"code reference outside the repository refused: {match.group(1)}")
        code, line = _source_of(path, match.group(2))
        lang = {".py": "python", ".c": "c", ".sql": "sql"}[path.suffix]
        return f"*`{match.group(1)}`, line {line}:*\n\n```{lang}\n{code}\n```"
    return CODE.sub(insert, text)


def build(md_path: Path, pdf_path: Path, edge: Path, workdir: Path) -> None:
    text = _with_code(_with_includes(md_path.read_text(encoding="utf-8")))
    body = markdown.markdown(_blank_line_before_lists(text),
                             extensions=["tables", "fenced_code", "sane_lists"])
    title = html.escape(md_path.stem)
    direction = "rtl" if _is_mostly_arabic(text) else "ltr"
    page = (f'<!DOCTYPE html><html dir="{direction}"><head><meta charset="utf-8"><title>{title}</title>'
            f'<base href="{md_path.parent.as_uri()}/">'
            f"<style>{CSS}</style></head><body>{body}</body></html>")
    html_file = workdir / (md_path.stem + ".html")
    html_file.write_text(page, encoding="utf-8")
    pdf_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_pdf = workdir / (md_path.stem + ".pdf")
    tmp_pdf.unlink(missing_ok=True)
    # Argument list, no shell: file names can never be read as commands (Lecture 8).
    subprocess.run(
        [str(edge), "--headless=new", "--disable-gpu", "--no-pdf-header-footer",
         f"--user-data-dir={workdir / 'edge-profile'}",
         f"--print-to-pdf={tmp_pdf}", html_file.as_uri()],
        check=True, timeout=120, capture_output=True,
    )
    if not tmp_pdf.exists() or tmp_pdf.stat().st_size == 0:
        sys.exit(f"Edge produced no PDF for {md_path.name}")
    try:
        pdf_path.write_bytes(tmp_pdf.read_bytes())   # a copy: the temp folder may be on another drive
    except PermissionError:
        sys.exit(f"{pdf_path.relative_to(ROOT)} is open in another program: close it and run again")
    print(f"  {pdf_path.relative_to(ROOT)}")


def main() -> None:
    edge = find_edge()
    jobs = [(SOURCE / src, ROOT / out) for src, out in DOCUMENTS.items()]
    jobs += [(src, out) for src, out in LOCAL_ONLY.items() if src.exists()]
    if len(sys.argv) > 1:   # build only the documents whose source name contains one of the arguments
        jobs = [(src, out) for src, out in jobs if any(a in src.name for a in sys.argv[1:])]
    print("Building PDFs:")
    with tempfile.TemporaryDirectory() as tmp:
        for md_path, pdf_path in jobs:
            build(md_path, pdf_path, edge, Path(tmp))


if __name__ == "__main__":
    main()
