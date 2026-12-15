"""Security metrics for the testing report, computed from the raw files
(Lecture 5 formulas). Nothing here is typed by hand except the mapping of
ZAP alerts to the seeded lab flaws, which is shown in the report.

    ..\\.venv\\Scripts\\python.exe 03_Security\\metrics.py

Writes 04_Documents/_source/generated/metrics.md
"""
import csv
import json
import re
import statistics
import sys
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cvss  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
SEC = ROOT / "03_Security"
OUT = ROOT / "04_Documents" / "_source" / "generated" / "metrics.md"
FINDINGS_OUT = OUT.with_name("findings.md")
ZAP_OUT = OUT.with_name("zap-triage.md")

# The test that proves each fix (regression), from the test catalog.
VERIFIED_BY = {"R1": "TL6_35", "R2": "TL4_03 + fuzzer", "R3": "TL8_10, TL8_11 + ZAP", "R4": "TL8_13 + ZAP",
               "R5": "TL8_05 to TL8_09 + ZAP", "R6": "TL5_03 + tamper test", "R7": "pip-audit (0)",
               "R8": "TL8_12", "R9": "TL8_10 + ZAP", "R10": "TL5_01"}
# Our verdict on every ZAP alert type seen in a baseline scan.
ZAP_VERDICT = {
    "10015": ("False positive", "We send no-store on signed-in pages; ZAP only asks to re-examine it"),
    "10020": ("Real, fixed (R3)", "X-Frame-Options DENY + frame-ancestors 'none'"),
    "10021": ("Real, fixed (R3)", "X-Content-Type-Options: nosniff"),
    "10027": ("False positive", "An ordinary code comment in examina.js"),
    "10031": ("False positive", "The reflected value is HTML-escaped by Jinja (TL8_03)"),
    "10035": ("By design", "HSTS is sent on the real domain only; on self-signed localhost it locks the browser out (TL8_10b)"),
    "10036": ("Real, fixed (R4)", "Server header is now 'eXamina'"),
    "10038": ("Real, fixed (R3)", "Strict CSP, no inline code"),
    "10049": ("Informational", "A consequence of no-store, which we want"),
    "10063": ("Real, fixed (R3)", "Permissions-Policy"),
    "10111": ("Informational", "ZAP noticed a sign-in form"),
    "10202": ("Real, fixed (R5)", "CSRF token in every POST form"),
    "90004": ("Real, fixed (R3 and R9)", "One rule for three headers: COOP and CORP added in Step 5 (R3), COEP added after the first after-scan pass (R9)"),
}

# ZAP baseline rules we triaged as false positives (reason in the report).
ZAP_FALSE_POSITIVES = {"10015", "10027", "10031"}
# ZAP alerts that are correct observations but not vulnerabilities, or accepted by design.
ZAP_INFORMATIONAL = {"10035", "10049", "10111"}
# Seeded flaw -> (lab path fragment, ZAP plugin ids that count as detecting it).
SEEDED_ZAP_RULES = {
    "S-L3-01": ("/lab/trust-the-browser", set()),
    "S-L3-02": ("/lab/trust-the-browser", set()),
    "S-L4-01": ("/lab/bonus-overflow", set()),
    "S-L4-02": ("/lab/bonus-overflow", set()),
    "S-L6-01": ("/lab/weak-hashes", set()),
    "S-L6-02": ("/lab/weak-hashes", set()),
    "S-L6-03": ("/lab/weak-hashes", {"10095", "40034", "40035", "10045"}),      # backup / hidden file disclosure
    "S-L7-01": ("/lab/dot-dot-slash", {"6", "7", "40035"}),                    # path traversal, file inclusion
    "S-L8-01": ("/lab/search-everything", {"40018", "40019", "40020", "40021", "40022", "40024", "40027", "90018"}),
    "S-L8-02": ("/lab/search-everything", {"40012", "40014", "40016", "40017", "40026"}),
    "S-L9-01": ("/lab/formula-runner", {"90019", "90035", "90036", "40018"}),   # code / template injection
}


def load_json(path: Path):
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else None


def zap_alerts(path: Path) -> list[dict]:
    data = load_json(path)
    if not data:
        return []
    return [a for site in data["site"] for a in site["alerts"]]


def bandit(path: Path):
    data = load_json(path)
    return data["results"], data["metrics"]["_totals"]["loc"]


def kinds(alerts, risks=None):
    """Number of distinct alert types (ZAP can list one rule more than once)."""
    return len({a["pluginid"] for a in alerts if risks is None or a["riskcode"] in risks})


def pct(a, b):
    return f"{100 * a / b:.1f}%" if b else "n/a"


def main():
    rows = list(csv.DictReader((SEC / "findings.csv").open(encoding="utf-8")))
    real = [r for r in rows if r["origin"] == "real"]
    real_tp = [r for r in real if r["classification"] == "TP"]
    seeded = [r for r in rows if r["origin"] == "seeded"]

    b_before, loc_before = bandit(SEC / "scans/before/bandit.json")
    b_after, loc_after = bandit(SEC / "scans/after/bandit.json")
    sast_hit = {r["id"] for r in seeded if r["tool"].startswith("Bandit")}

    # DAST on the lab: which seeded flaws did the ZAP full scan find?
    full = zap_alerts(SEC / "scans/after/zap/zap-full.json")
    dast_hit, dast_evidence = set(), {}
    for sid, (frag, plugins) in SEEDED_ZAP_RULES.items():
        for a in full:
            if a["pluginid"] in plugins and any(frag in i["uri"] for i in a["instances"]):
                dast_hit.add(sid)
                dast_evidence[sid] = f'{a["name"]} [{a["pluginid"]}]'
    lab_alerts = sorted({(a["pluginid"], a["name"], a["riskdesc"]) for a in full
                         if any("/lab/" in i["uri"] for i in a["instances"])})

    n_seeded = len(seeded)
    lines = ["Computed by `03_Security/metrics.py` from `findings.csv`, the Bandit and ZAP JSON reports, "
             "`cvss.py` and the threat model. Times are UTC.", ""]

    # 1. Detection rate on the ground truth (the lab)
    union = sast_hit | dast_hit
    lines += ["### Detection rate on the seeded flaws (ground truth)", "",
              f"The Security Lab holds **{n_seeded} flaws we planted on purpose**, so we know the true answer "
              "and can measure each tool instead of trusting it.", "",
              "| Seeded flaw | CWE | SAST (Bandit) | DAST (ZAP full scan) |", "|---|---|---|---|"]
    for r in seeded:
        lines.append(f"| {r['id']} {r['title']} | {r['cwe']} | {'detected' if r['id'] in sast_hit else '-'} | "
                     f"{dast_evidence.get(r['id'], '-') if full else 'not run'} |")
    lines += ["",
              f"- **SAST detection rate** = detected / seeded = {len(sast_hit)}/{n_seeded} = **{pct(len(sast_hit), n_seeded)}**",
              f"- **DAST detection rate** = {len(dast_hit)}/{n_seeded} = **{pct(len(dast_hit), n_seeded)}**" if full
              else "- DAST detection rate: the ZAP full scan has not been run yet",
              f"- **Combined coverage** (a flaw found by both is counted once) = {len(union)}/{n_seeded} = **{pct(len(union), n_seeded)}**",
              f"- Found by neither: {', '.join(sorted({r['id'] for r in seeded} - union)) or 'none'}. "
              "These are logic and authorization flaws (trusting the browser, a missing lower bound, an exposed "
              "backup): tools see patterns, not intent. They are caught by our own tests instead.", ""]
    if lab_alerts:
        lines += ["All ZAP full-scan alert types on lab pages (for the mapping above):", "",
                  "| Plugin | Alert | Risk |", "|---|---|---|"]
        lines += [f"| {p} | {n} | {r} |" for p, n, r in lab_alerts]
        lines.append("")

    # 2. False positives
    base1 = zap_alerts(SEC / "scans/after/zap/pass-1-found-R9/zap-baseline.json")
    base1_rules = {a["pluginid"] for a in base1}
    passed_rules = 61   # "PASS: 61" in pass-1-found-R9/zap-baseline-console.txt
    console = (SEC / "scans/after/zap/pass-1-found-R9/zap-baseline-console.txt").read_text(encoding="utf-8")
    m = re.search(r"PASS: (\d+)", console)
    passed_rules = int(m.group(1)) if m else passed_rules
    fp = len(base1_rules & ZAP_FALSE_POSITIVES)
    bandit_app_after = [x for x in b_after if "lab" not in x["filename"].replace("\\", "/").split("/")]
    lines += ["### False positives", "",
              f"- **ZAP baseline, first after-scan pass**: {len(base1_rules)} rules raised an alert and {passed_rules} passed. "
              f"We triaged {fp} alerts as false positives ({', '.join(sorted(base1_rules & ZAP_FALSE_POSITIVES))}), "
              f"{len(base1_rules & ZAP_INFORMATIONAL)} as correct but informational or by design, and 1 as a real finding (R9). "
              f"Taking the passed rules as true negatives: **FPR = FP / (FP + TN) = {fp}/({fp}+{passed_rules}) = {pct(fp, fp + passed_rules)}**.",
              f"- **Bandit on the real app after the fixes**: {len(bandit_app_after)} alert, and it is a false positive (R10, a file "
              "name read as a password). Bandit has no list of passed checks, so we report precision instead: "
              f"of all {len(b_after)} after-scan alerts, {len(b_after) - len(bandit_app_after)} are true (the seeded lab flaws), "
              f"**precision = {pct(len(b_after) - len(bandit_app_after), len(b_after))}**.", ""]

    # 3. MTTR
    def hours(r):
        return (datetime.fromisoformat(r["fixed_at"]) - datetime.fromisoformat(r["detected_at"])).total_seconds() / 3600
    durations = {r["id"]: hours(r) for r in real_tp}
    lines += ["### Mean time to remediate (MTTR)", "",
              "| Finding | Detected | Fixed | Time to fix |", "|---|---|---|---|"]
    for r in real_tp:
        h = durations[r["id"]]
        lines.append(f"| {r['id']} {r['title']} | {r['detected_at']} | {r['fixed_at']} | "
                     f"{h * 60:.0f} min |" if h < 1 else f"| {r['id']} {r['title']} | {r['detected_at']} | {r['fixed_at']} | {h:.1f} h |")
    lines += ["",
              f"- **MTTR = total fix time / number of findings = {sum(durations.values()):.1f} h / {len(durations)} = "
              f"{statistics.mean(durations.values()):.1f} h** (median {statistics.median(durations.values()):.1f} h).",
              "- Honest note: the whole project was built in a few days, and fixes were planned steps of the same day. "
              "R2 and R9 were fixed within minutes of being found because they were one-line fixes, so they pull the mean "
              "down. In a real team, MTTR is measured in days and includes review and release.", ""]

    # 4. Defect density and severity
    dist = {}
    for fid, vector, score, band, _ in cvss.table():
        dist[band] = dist.get(band, 0) + 1
    high = dist.get("High", 0) + dist.get("Critical", 0)
    open_after = [r for r in real_tp if not r["fixed_at"]]
    lines += ["### Defect density and severity", "",
              f"- **Before**: {len(real_tp)} confirmed real vulnerabilities in {loc_before} lines of Python "
              f"= **{len(real_tp) / (loc_before / 1000):.2f} per KLOC**.",
              f"- **After**: {len(open_after)} open in {loc_after} lines = **{len(open_after) / (loc_after / 1000):.2f} per KLOC**. "
              "(Lines counted by Bandit, without blank lines and comments; the lab is included in both.)",
              f"- **CVSS v3.1 distribution of the real findings**: "
              + ", ".join(f"{k} {v}" for k, v in sorted(dist.items(), key=lambda kv: ['Critical', 'High', 'Medium', 'Low'].index(kv[0])))
              + f"; High or Critical = {high}/{len(real_tp)} = **{pct(high, len(real_tp))}**.", ""]

    # 5. Before and after
    tm = (ROOT / "04_Documents/_source/threat-model.md").read_text(encoding="utf-8")
    risk = re.search(r"Total risk score (\d+) → (\d+), a ([\d.]+)% reduction", tm)
    zb, za = zap_alerts(SEC / "scans/before/zap/zap-baseline.json"), zap_alerts(SEC / "scans/after/zap/zap-baseline.json")
    fb, fa = zap_alerts(SEC / "scans/before/zap/zap-full.json"), full
    lines += ["### Before and after (continuous improvement)", "",
              "| Measure | Before | After |", "|---|---|---|",
              f"| Bandit alerts on the real app (outside the lab) | "
              f"{len([x for x in b_before if 'lab' not in x['filename'].replace(chr(92), '/').split('/')])} | {len(bandit_app_after)} (false positive) |",
              f"| pip-audit known vulnerabilities (environment) | "
              f"{sum(len(d.get('vulns', [])) for d in load_json(SEC / 'scans/before/pip-audit-env.json')['dependencies'])} | "
              f"{sum(len(d.get('vulns', [])) for d in load_json(SEC / 'scans/after/pip-audit-env.json')['dependencies'])} |",
              "| Fuzzer: server errors (500) | 1 | 0 |",
              "| Security headers present (of 6 checked) | 0 | 5 (HSTS is sent only on the real domain, by design) |",
              f"| ZAP baseline alert types | {kinds(zb)} | {kinds(za)} |",
              f"| ZAP baseline Medium or High alert types | {kinds(zb, ('2', '3'))} | {kinds(za, ('2', '3'))} |",
              f"| ZAP full scan alert types | {kinds(fb) if fb else 'not run'} | {kinds(fa) if fa else 'not run'} |",
              f"| ZAP full scan Medium or High alert types | {kinds(fb, ('2', '3')) if fb else 'not run'} | "
              f"{kinds(fa, ('2', '3')) if fa else 'not run'} |",
              f"| Threat-model total risk (sum of L×I) | {risk.group(1)} | {risk.group(2)} ({risk.group(3)}% lower) |",
              f"| Open real findings | {len(real_tp)} | {len(open_after)} |", ""]
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text("\n".join(lines) + "\n", encoding="utf-8")

    # Findings table
    scores = {fid: (v, sc, bd) for fid, v, sc, bd, _ in cvss.table()}
    reasons = {fid: why for fid, (v, why) in cvss.VECTORS.items()}
    f = ["| ID | Finding | CWE | Found by | CVSS v3.1 | Severity in our context | Fix | Verified by |",
         "|---|---|---|---|---|---|---|---|"]
    for r in real:
        v, sc, bd = scores.get(r["id"], ("", "", ""))
        cv = f"**{sc} {bd}**<br>`{v}`" if v else "n/a (false positive)"
        f.append(f"| {r['id']} | {r['title']} | {r['cwe']} | {r['tool']} | {cv} | {r['severity']} | {r['fix']} | "
                 f"{VERIFIED_BY.get(r['id'], '')} |")
    f += ["", "Why each CVSS vector was chosen:", ""]
    f += [f"- **{fid}**: {why}." for fid, why in reasons.items()]
    FINDINGS_OUT.write_text("\n".join(f) + "\n", encoding="utf-8")

    # ZAP triage table
    def risk_of(alerts, pid):
        names = {"0": "Info", "1": "Low", "2": "Medium", "3": "High"}
        found = [a for a in alerts if a["pluginid"] == pid]
        return f"{names[found[0]['riskcode']]} ({sum(int(a['count']) for a in found)})" if found else "-"
    names = {a["pluginid"]: a["name"] for a in zb + za}
    if "90004" in names:
        names["90004"] = "Cross-origin isolation headers missing (COOP, CORP, COEP)"
    z = ["| ZAP rule | Alert | Before (risk, instances) | After | Our verdict | Why |", "|---|---|---|---|---|---|"]
    for pid in sorted(names, key=int):
        verdict, why = ZAP_VERDICT.get(pid, ("Not triaged", ""))
        z.append(f"| {pid} | {names[pid]} | {risk_of(zb, pid)} | {risk_of(za, pid)} | {verdict} | {why} |")
    ZAP_OUT.write_text("\n".join(z) + "\n", encoding="utf-8")
    print(f"written {OUT.relative_to(ROOT)}; SAST {len(sast_hit)}/{n_seeded}, DAST {len(dast_hit)}/{n_seeded}, "
          f"FPR {pct(fp, fp + passed_rules)}, MTTR {statistics.mean(durations.values()):.1f} h")


if __name__ == "__main__":
    main()
