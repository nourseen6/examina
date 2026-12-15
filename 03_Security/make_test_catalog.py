"""Runs the whole test suite and writes the test-case table of the Security
Testing Report from the real results (nothing typed by hand can drift from
what the tests actually do).

    ..\\.venv\\Scripts\\python.exe 03_Security\\make_test_catalog.py

Outputs:
    03_Security/evidence/test-results.xml           JUnit XML from pytest (raw evidence)
    04_Documents/_source/generated/test-cases.md     the table, included in the report
"""
import re
import subprocess
import sys
import xml.etree.ElementTree as ET
from collections import OrderedDict
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "01_Source_Code"
XML = ROOT / "03_Security" / "evidence" / "test-results.xml"
OUT = ROOT / "04_Documents" / "_source" / "generated" / "test-cases.md"

LECTURES = {
    "3": "L3 Input validation", "4": "L4 Memory safety", "5": "L5 Secure SDLC and testing",
    "6": "L6 Authentication and crypto", "7": "L7 Files and OS", "8": "L8 Web security", "9": "L9 Malware and resources",
}

# The security mechanism each test exercises.
MECHANISM = {
    "TL3_01": "Generic error page", "TL3_02": "Error reference id, details only in the server log",
    "TL3_03": "Clean 404 for unknown paths", "TL3_04": "Allow-list regex per field",
    "TL3_05": "Mass-assignment protection", "TL3_06": "Unique account constraint",
    "TL3_07": "Server-side form validation", "TL3_08": "Exact JSON shape, type checks",
    "TL4_01": "Database CHECK constraints (defense in depth)", "TL4_02": "Index bounds check",
    "TL4_03": "Bounded integer URL converter", "TL4_04": "Range and length limits",
    "TL4_05": "ASan / fortify evidence (C exercise)",
    "TL5_01": "SAST (Bandit) on the app", "TL5_02": "SAST ground truth (seeded flaws)",
    "TL5_03": "Dependency pinning with hashes", "TL5_04": "Vulnerability management record",
    "TL6_01": "bcrypt with unique salts", "TL6_02": "Random secret key outside the code",
    "TL6_03": "HTTPS certificate", "TL6_04": "Secure cookie defaults", "TL6_05": "bcrypt cost 12",
    "TL6_06": "Password policy", "TL6_07": "Account lockout", "TL6_08": "No user enumeration",
    "TL6_09": "Rate limit per IP", "TL6_10": "Role-based access control", "TL6_11": "Authentication required",
    "TL6_12": "__Host- cookie flags", "TL6_13": "Session token stored as a hash",
    "TL6_14": "Session rotation (fixation)", "TL6_15": "Server-side logout",
    "TL6_16": "Idle timeout", "TL6_17": "No caching of signed-in pages", "TL6_18": "Two-step verification for staff",
    "TL6_19": "One-time TOTP codes", "TL6_20": "TOTP secret encrypted (AES-GCM)",
    "TL6_21": "Key file permissions", "TL6_22": "Object ownership (IDOR)", "TL6_23": "Object ownership (IDOR)",
    "TL6_24": "Answer key never sent", "TL6_25": "RBAC on the API", "TL6_26": "API authentication",
    "TL6_27": "Server-side time window", "TL6_28": "Server-side deadline", "TL6_29": "One attempt (race-safe)",
    "TL6_30": "HMAC-signed receipt", "TL6_31": "HMAC-signed receipt", "TL6_32": "Encryption at rest",
    "TL6_33": "Purpose-bound encryption", "TL6_34": "Least exposure of the key", "TL6_35": "No secret in source code",
    "TL7_01": "File type allow-list", "TL7_02": "Magic-byte check", "TL7_03": "Streamed size limit",
    "TL7_04": "Random stored names", "TL7_05": "Storage outside the web root",
    "TL7_06": "Path canonicalization", "TL7_07": "Temporary file cleanup", "TL7_08": "Download authorization",
    "TL7_09": "Upload window", "TL7_10": "Upload window", "TL7_11": "Attachment + sandbox CSP + nosniff",
    "TL7_12": "Read-only database connection", "TL7_13": "Old file removed on replace",
    "TL8_01": "Parameterized SQL", "TL8_02": "LIKE wildcard escaping", "TL8_03": "Output encoding (reflected XSS)",
    "TL8_04": "Output encoding (stored XSS)", "TL8_05": "CSRF token", "TL8_06": "CSRF token",
    "TL8_07": "CSRF header on the API", "TL8_08": "CSRF token bound to the session",
    "TL8_09": "CSRF cookie flags", "TL8_10": "Security headers", "TL8_10b": "HSTS scope",
    "TL8_11": "Strict CSP (no inline code)", "TL8_12": "No third-party resources", "TL8_13": "No version banner",
    "TL9_01": "Request size limit", "TL9_02": "Append-only security log", "TL9_03": "API rate limit",
    "TL9_04": "Account disable kills sessions", "TL9_05": "Active-content scan",
    "TL9_06": "File integrity hash", "TL9_07": "JSON size limit before parsing",
}

# Where a test came from a finding, or a test failure led to a fix.
CORRECTIVE = {
    "TL4_03": "Regression for R2 (500 on huge id), fixed with a bounded converter",
    "TL6_35": "Regression for R1 (hard-coded demo password)",
    "TL5_03": "Regression for R6 and R7 (unpinned dependencies, old pip)",
    "TL8_05": "Fix for R5 (no CSRF tokens)", "TL8_06": "Fix for R5", "TL8_07": "Fix for R5", "TL8_08": "Fix for R5",
    "TL8_09": "Fix for R5", "TL8_10": "Fix for R3 and R9 (missing headers)",
    "TL8_10b": "Failed first: HSTS on localhost locked the browser out; now sent on the real domain only",
    "TL8_12": "Fix for R8 (third-party fonts and photos)", "TL8_13": "Fix for R4 (version banner)",
    "TL9_04": "Failed first: a disabled account could still sign in; sign-in and the session check now refuse it",
    "TL6_14": "Failed once after CSRF was added: a test-client problem (stale session); the client was corrected",
    "TL7_04": "Failed first: the test name broke the display-name rule; test input corrected",
    "TL5_01": "R10 (Bandit false positive) triaged and marked with its reason",
}


def humanize(name: str) -> str:
    text = name.replace("_", " ").strip()
    return text[:1].upper() + text[1:]


def run_pytest() -> int:
    XML.parent.mkdir(parents=True, exist_ok=True)
    return subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider",
                           f"--junitxml={XML}"], cwd=APP).returncode


def test_sources() -> dict:
    """name -> (line, the inputs a test sends), read from the test files themselves."""
    import ast
    found = {}
    for path in sorted((ROOT / "01_Source_Code" / "tests").glob("test_*.py")):
        text = path.read_text(encoding="utf-8")
        for node in ast.walk(ast.parse(text)):
            if not (isinstance(node, ast.FunctionDef) and node.name.startswith("test_TL")):
                continue
            calls = []
            for sub in ast.walk(node):
                if isinstance(sub, ast.Call) and isinstance(sub.func, ast.Name) and \
                        sub.func.id in ("login", "upload", "signup", "post", "save") and len(sub.args) > 1:
                    src = ", ".join(ast.get_source_segment(text, a) or "" for a in sub.args[1:])
                    if src and f"{sub.func.id}({src})" not in calls:
                        calls.append(f"{sub.func.id}({src})")
                if isinstance(sub, ast.Call) and isinstance(sub.func, ast.Attribute) and \
                        sub.func.attr in ("get", "post", "execute", "upload") and sub.args:
                    src = ast.get_source_segment(text, sub.args[0]) or ""
                    if src and src not in calls and not src.startswith(("BASE", "CSRF")):
                        calls.append(f"{sub.func.attr.upper() if sub.func.attr in ('get', 'post') else sub.func.attr} {src}")
            found[node.name] = (node.lineno, calls)
    return found


def main() -> None:
    code = run_pytest()
    tree = ET.parse(XML)
    suite = tree.getroot().find("testsuite") if tree.getroot().tag == "testsuites" else tree.getroot()
    cases = OrderedDict()
    total = passed = 0
    for tc in suite.iter("testcase"):
        total += 1
        failed = tc.find("failure") is not None or tc.find("error") is not None
        skipped = tc.find("skipped") is not None
        passed += not failed and not skipped
        m = re.match(r"test_(TL(\d)_\d+b?)_(.+?)(\[(.*)\])?$", tc.get("name"))
        if not m:
            continue
        tid, lecture, rest, _, param = m.groups()
        c = cases.setdefault(tid, {"lecture": lecture, "name": humanize(rest), "file": tc.get("classname").split(".")[-1],
                                   "fn": tc.get("name").split("[")[0], "runs": 0, "ok": 0, "inputs": []})
        c["runs"] += 1
        c["ok"] += not failed and not skipped
        if param:
            c["inputs"].append(param)

    def key(t):
        n = re.match(r"TL(\d)_(\d+)(b?)", t).groups()
        return int(n[0]), int(n[1]), n[2]

    sources = test_sources()
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    lines = [f"Generated by `03_Security/make_test_catalog.py` on {now} from a full pytest run "
             f"({passed} of {total} test runs passed; pytest exit code {code}). "
             f"Raw results: `03_Security/evidence/test-results.xml`.", ""]
    per_lecture = OrderedDict((k, 0) for k in LECTURES)
    for tid in sorted(cases, key=key):
        per_lecture[cases[tid]["lecture"]] += 1
    lines += ["| Lecture | Security test cases |", "|---|---|"]
    lines += [f"| {LECTURES[k]} | {v} |" for k, v in per_lecture.items()]
    lines += ["", f"**{len(cases)} security test cases** ({sum(c['runs'] for c in cases.values())} runs with their inputs), "
              f"plus {total - sum(c['runs'] for c in cases.values())} functional and fuzz runs.", ""]
    for k, title in LECTURES.items():
        ids = [t for t in sorted(cases, key=key) if cases[t]["lecture"] == k]
        if not ids:
            continue
        lines += [f"### {title}", "",
                  "| ID | Mechanism | Test: action and expected result | Inputs sent | Result | Evidence (file, line) | Corrective action |",
                  "|---|---|---|---|---|---|---|"]
        for t in ids:
            c = cases[t]
            line, calls = sources.get(c["fn"], (0, []))
            cleaned = []
            for raw in c["inputs"]:
                v = re.sub(r"-\d+-params\d+$|-?params\d+$", "", raw)
                if v and not re.fullmatch(r"[a-z_]+\d+", v) and v not in cleaned:
                    cleaned.append(v)
            shown = cleaned or calls
            inputs = "<br>".join(f"`{i[:60].replace('|', '/')}`" for i in shown[:4]) or "(state set up in the test)"
            if len(shown) > 4:
                inputs += f"<br>(+{len(shown) - 4} more)"
            result = f"**{'PASS' if c['ok'] == c['runs'] else 'FAIL'}** {c['ok']}/{c['runs']}"
            lines.append(f"| {t} | {MECHANISM.get(t, '')} | {c['name']} | {inputs} | {result} | "
                         f"`{c['file']}.py`<br>line {line} | {CORRECTIVE.get(t, 'None needed')} |")
        lines.append("")
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text("\n".join(lines), encoding="utf-8")
    missing = [t for t in cases if t not in MECHANISM]
    print(f"{len(cases)} test cases, {passed}/{total} runs passed, written to {OUT.relative_to(ROOT)}")
    if missing:
        print("no mechanism text for:", missing)
    sys.exit(code)


if __name__ == "__main__":
    main()
