"""Step 8 tests: the lectures that had fewer than 3 tests.

Lecture 4 (memory safety, in the app and in the C exercise) and Lecture 5
(the security process itself: SAST, dependency pinning, the findings log).
"""
import csv
import re
import subprocess
import sys
from datetime import datetime
from pathlib import Path

import pytest

from test_step2_accounts import BASE, INSTRUCTOR, enroll_and_sign_in_staff
from test_step3_exams import new_exam_form, post

ROOT = Path(__file__).resolve().parents[2]           # the repository
APP = ROOT / "01_Source_Code"
EVIDENCE = ROOT / "03_Security" / "evidence" / "c_memory_safety"


# ---------------------------------------------------------------- Lecture 4: memory safety

@pytest.mark.parametrize("path", [
    "/exams/99999999999999999999999",               # bigger than SQLite's 64-bit integer (R2)
    "/exams/9223372036854775808",                   # 2**63: one past the largest 64-bit value
    "/files/18446744073709551616",                  # 2**64
    "/exams/-1",
])
def test_TL4_03_huge_or_negative_ids_in_the_url_are_a_clean_404(client, path):
    """Regression test for R2: the fuzzer found that a huge id crashed the server with 500."""
    assert client.get(path, base_url=BASE).status_code == 404


@pytest.mark.parametrize("changes", [
    {"duration_min": "9223372036854775808"},        # 2**63
    {"duration_min": "99999999999999999999"},
    {"duration_min": "-30"},
    {"title": "A" * (1024 * 1024)},                 # 1 MB in a text field
])
def test_TL4_04_huge_values_are_rejected_before_they_are_stored(app, client, db, changes):
    enroll_and_sign_in_staff(app, client, INSTRUCTOR)
    before = db.execute("SELECT COUNT(*) AS n FROM exams").fetchone()["n"]
    assert post(client, "/instructor/exams/new", new_exam_form(**changes)).status_code == 400
    assert db.execute("SELECT COUNT(*) AS n FROM exams").fetchone()["n"] == before


def test_TL4_05_c_exercise_evidence_matches_what_each_build_should_do():
    """The C exercise (c_memory_safety/run_all.sh) saved one output per run.
    Every vulnerable run must contain an AddressSanitizer report (or the
    fortify abort), and no fixed run may contain one."""
    summary = (EVIDENCE / "SUMMARY.txt").read_text(encoding="utf-8")
    assert "passed 16, failed 0" in summary
    runs = {f.stem: f.read_text(encoding="utf-8", errors="replace") for f in EVIDENCE.glob("0*.txt")}
    assert len(runs) == 16
    for name, text in runs.items():
        if name.endswith("-asan") and "-vuln-" in name:
            assert "ERROR: AddressSanitizer" in text, name
        if "-fixed-" in name:
            assert "Sanitizer" not in text, name
    assert "*** buffer overflow detected ***" in runs["01-vuln-attack-hardened"]
    assert "KEY: 2,1,3" in runs["03-vuln-overread-plain"]       # the leak that no flag stops


# ---------------------------------------------------------------- Lecture 5: the process

def _bandit(target: Path, *extra: str) -> str:
    result = subprocess.run([sys.executable, "-m", "bandit", "-r", str(target), "-f", "txt", "-q", *extra],
                            capture_output=True, text=True, cwd=APP)
    return result.stdout


def test_TL5_01_sast_finds_nothing_in_the_real_app():
    """Bandit on everything except the deliberately vulnerable lab: no issue.
    (The one false positive, R10, is marked # nosec with its reason.)"""
    pytest.importorskip("bandit")
    out = _bandit(APP / "examina", "-x", str(APP / "examina" / "lab"))
    assert ">> Issue" not in out, out


def test_TL5_02_sast_still_detects_the_seeded_flaws():
    """The lab is the ground truth: if Bandit stopped seeing these, our
    detection-rate numbers would be wrong. B324 MD5, B105 hard-coded secret,
    B608 SQL built from strings, B307 eval."""
    pytest.importorskip("bandit")
    out = _bandit(APP / "examina" / "lab")
    for rule in ("B324", "B105", "B608", "B307"):
        assert f"[{rule}:" in out, rule


def test_TL5_03_every_dependency_is_pinned_with_a_hash():
    for name in ("requirements.txt", "requirements-dev.txt"):
        text = (APP / name).read_text(encoding="utf-8")
        packages = re.findall(r"^([A-Za-z0-9_.-]+)==[^\s\\]+", text, re.M)
        assert packages, name
        blocks = re.split(r"^(?=[A-Za-z0-9_.-]+==)", text, flags=re.M)[1:]
        assert len(blocks) == len(packages)
        for block in blocks:
            assert "--hash=sha256:" in block, block.splitlines()[0]
        assert not re.search(r"^[A-Za-z0-9_.-]+\s*(>=|~=|>|<)", text, re.M), f"{name}: a range instead of a pin"


def test_TL5_04_every_real_finding_is_fixed_or_triaged():
    """The findings log is the vulnerability-management record (Discover ->
    Analyze -> Remediate -> Verify). Every true positive needs a fix time after
    its detection time; a false positive needs a written reason."""
    rows = list(csv.DictReader((ROOT / "03_Security" / "findings.csv").open(encoding="utf-8")))
    real = [r for r in rows if r["origin"] == "real"]
    assert len(real) >= 9
    for r in real:
        if r["classification"] == "TP":
            assert r["fixed_at"], r["id"]
            assert datetime.fromisoformat(r["fixed_at"]) > datetime.fromisoformat(r["detected_at"]), r["id"]
        else:
            assert r["classification"] == "FP" and len(r["fix"]) > 20, r["id"]
        assert r["cwe"].startswith("CWE-"), r["id"]

@pytest.mark.parametrize("record_id, valid", [
    (-1, False),
    (0, False),
    (1, True),
    (2147483647, True),
    (2147483648, False),
])
def test_TL4_06_record_id_bounds(app, record_id, valid):
    from werkzeug.exceptions import NotFound

    adapter = app.url_map.bind("localhost")
    path = f"/exams/{record_id}"

    if valid:
        _, values = adapter.match(path)
        assert values["exam_id"] == record_id
    else:
        with pytest.raises(NotFound):
            adapter.match(path)