"""Lab challenge, Lecture 7: a download that trusts the file name.

SEEDED-L7-01 (CWE-22: path traversal)

Sandbox: the traversal works inside instance/lab/ only. A final guard stops
any path that leaves the lab folder, so this training bug can never read
real files on the computer.
"""
import os
from pathlib import Path

from flask import abort, request, send_file

from .. import lab_dir, login_required

CHALLENGE = {
    "slug": "dot-dot-slash",
    "title": "The download that walks out of its folder",
    "lecture": 7, "difficulty": "Easy", "cwe": "CWE-22",
    "goal": "The course page lets you download handouts. Read the file instructors/answer-key.txt, which students should never see.",
    "hint": "The download link passes a file name. What does ../ mean in a path?",
    "root_cause": "The file name from the URL is joined to the folder path and opened, with no check that the result "
                  "is still inside the handouts folder. ../ climbs out of it.",
    "vulnerable": 'path = os.path.join(HANDOUTS, request.args["file"])   # "../instructors/answer-key.txt"\n'
                  'return send_file(path)',
    "secure": '# Step 4 in eXamina (files.py)\n'
              'stored = secrets.token_hex(16) + ".pdf"           # random name, the user never chooses it\n'
              'path = (UPLOAD_DIR / stored).resolve()\n'
              'if not path.is_relative_to(UPLOAD_DIR.resolve()):  # realpath check\n'
              '    abort(404)\n'
              '# + the file row must belong to this user or their exam',
    "blocked_by": "eXamina never uses a name from the user as a path: files get random names, the resolved path is "
                  "checked to stay inside the upload folder, and ownership is checked (Step 4 tests).",
}


def seed(conn, flag, files: Path):
    (files / "handouts").mkdir(parents=True, exist_ok=True)
    (files / "instructors").mkdir(parents=True, exist_ok=True)
    (files / "handouts" / "week1-intro.txt").write_text("Week 1: what secure programming means.\n", encoding="utf-8")
    (files / "handouts" / "week2-validation.txt").write_text("Week 2: allow lists beat deny lists.\n", encoding="utf-8")
    (files / "instructors" / "answer-key.txt").write_text(
        f"Midterm answer key (fictional)\n1-B 2-A 3-B 4-B 5-C\n\nFlag: {flag}\n", encoding="utf-8")


def page_context():
    return {"handouts": sorted(p.name for p in (lab_dir() / "handouts").glob("*.txt"))}


def register(bp):
    def download():
        name = request.args.get("file", "")[:200]
        handouts = str(lab_dir() / "handouts")
        path = os.path.join(handouts, name)                  # SEEDED-L7-01: user input becomes a path
        # Sandbox guard (not part of the lesson): never leave the lab folder.
        real = Path(os.path.realpath(path))
        if not real.is_relative_to(lab_dir().resolve()) or not real.is_file():
            abort(404)
        return send_file(real, mimetype="text/plain", as_attachment=False)
    bp.add_url_rule(f"/{CHALLENGE['slug']}/download", "c7_download", login_required(download))
