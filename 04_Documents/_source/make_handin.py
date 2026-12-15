"""Build the hand-in ZIP in the layout the course requires.

    .venv\\Scripts\\python.exe 04_Documents\\_source\\make_handin.py <group number>

Only files tracked by git go in, so instance/ (keys, database, demo password), .venv and
private notes can never leak into the hand-in. A SHA256SUMS.txt inside the ZIP lists the
hash of every file, so the grader can check that nothing changed (Lecture 9: integrity).
The ZIP is written to 08_Private/handin/ (git-ignored).
"""
import hashlib
import subprocess
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

# folder in the repository -> folder in the ZIP
FOLDERS = {"01_Source_Code": "01_Source_Code", "02_Database": "02_Database",
           "03_Security": "07_Security_Testing_Evidence"}
# file in the repository -> name in the ZIP
FILES = {"04_Documents/Technical-Report.pdf": "03_Technical_Report.pdf",
         "04_Documents/Security-Testing-Report.pdf": "04_Security_Testing_Report.pdf",
         "04_Documents/Presentation.pptx": "05_Project_Presentation.pptx",
         "04_Documents/Group-Contributions.pdf": "06_Group_Contributions.pdf",
         "README.txt": "README.txt"}


def tracked(folder: str) -> list[str]:
    out = subprocess.run(["git", "ls-files", "-z", folder], cwd=ROOT, capture_output=True, check=True).stdout
    return [p for p in out.decode("utf-8").split("\0") if p]


def main() -> None:
    if len(sys.argv) != 2 or not sys.argv[1].isdigit():
        sys.exit("usage: make_handin.py <group number>")
    group = sys.argv[1].zfill(2)
    name = f"CSS404_Group_{group}_Project"
    entries = {}
    for src, dst in FOLDERS.items():
        for path in tracked(src):
            entries[f"{name}/{dst}/{path[len(src) + 1:]}"] = ROOT / path
    for src, dst in FILES.items():
        if not (ROOT / src).exists():
            sys.exit(f"missing: {src}")
        entries[f"{name}/{dst}"] = ROOT / src
    sums = []
    out_dir = ROOT / "08_Private" / "handin"
    out_dir.mkdir(parents=True, exist_ok=True)
    out = out_dir / f"{name}.zip"
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as z:
        for arc, path in sorted(entries.items()):
            data = path.read_bytes()
            z.writestr(arc, data)
            sums.append(f"{hashlib.sha256(data).hexdigest()}  {arc[len(name) + 1:]}")
        z.writestr(f"{name}/SHA256SUMS.txt", "\n".join(sums) + "\n")
    print(f"{out}  ({len(entries)} files, {out.stat().st_size / 1e6:.1f} MB)")
    print(f"ZIP SHA-256: {hashlib.sha256(out.read_bytes()).hexdigest()}")


if __name__ == "__main__":
    main()
