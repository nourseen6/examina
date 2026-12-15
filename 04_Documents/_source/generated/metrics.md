Computed by `03_Security/metrics.py` from `findings.csv`, the Bandit and ZAP JSON reports, `cvss.py` and the threat model. Times are UTC.

### Detection rate on the seeded flaws (ground truth)

The Security Lab holds **11 flaws we planted on purpose**, so we know the true answer and can measure each tool instead of trusting it.

| Seeded flaw | CWE | SAST (Bandit) | DAST (ZAP full scan) |
|---|---|---|---|
| S-L3-01 Validation only in the browser | CWE-602 | - | not run |
| S-L3-02 Role taken from the form (mass assignment) | CWE-915 | - | not run |
| S-L4-01 int8 wraparound | CWE-190 | - | not run |
| S-L4-02 Range check without lower bound | CWE-839 | - | not run |
| S-L6-01 Unsalted MD5 password hashes | CWE-916 | detected | not run |
| S-L6-02 Hard-coded token and password | CWE-798 | detected | not run |
| S-L6-03 Database backup downloadable | CWE-538 | - | not run |
| S-L7-01 Path traversal in download | CWE-22 | - | not run |
| S-L8-01 SQL injection in search | CWE-89 | detected | not run |
| S-L8-02 Reflected XSS via |safe | CWE-79 | - | not run |
| S-L9-01 eval of user input | CWE-95 | detected | not run |

- **SAST detection rate** = detected / seeded = 4/11 = **36.4%**
- DAST detection rate: the ZAP full scan has not been run yet
- **Combined coverage** (a flaw found by both is counted once) = 4/11 = **36.4%**
- Found by neither: S-L3-01, S-L3-02, S-L4-01, S-L4-02, S-L6-03, S-L7-01, S-L8-02. These are logic and authorization flaws (trusting the browser, a missing lower bound, an exposed backup): tools see patterns, not intent. They are caught by our own tests instead.

### False positives

- **ZAP baseline, first after-scan pass**: 7 rules raised an alert and 61 passed. We triaged 3 alerts as false positives (10015, 10027, 10031), 3 as correct but informational or by design, and 1 as a real finding (R9). Taking the passed rules as true negatives: **FPR = FP / (FP + TN) = 3/(3+61) = 4.7%**.
- **Bandit on the real app after the fixes**: 1 alert, and it is a false positive (R10, a file name read as a password). Bandit has no list of passed checks, so we report precision instead: of all 6 after-scan alerts, 5 are true (the seeded lab flaws), **precision = 83.3%**.

### Mean time to remediate (MTTR)

| Finding | Detected | Fixed | Time to fix |
|---|---|---|---|
| R1 Demo password hard-coded in source | 2026-12-15 15:37:31 | 2026-12-15 20:45:05 | 5.1 h |
| R2 Unbounded integer in URL overflows SQLite and returns 500 | 2026-12-15 15:37:31 | 2026-12-15 15:38:54 | 1 min |
| R3 Missing security headers (HSTS CSP X-Frame-Options nosniff Referrer-Policy Permissions-Policy) | 2026-12-15 15:37:31 | 2026-12-15 20:32:25 | 4.9 h |
| R4 Server banner discloses Werkzeug and Python versions | 2026-12-15 15:37:31 | 2026-12-15 20:32:25 | 4.9 h |
| R5 No CSRF token on state-changing forms (SameSite=Lax only) | 2026-12-15 15:37:31 | 2026-12-15 20:32:25 | 4.9 h |
| R6 Dependencies not pinned and not hash-verified | 2026-12-15 15:37:31 | 2026-12-15 20:45:05 | 5.1 h |
| R7 Known vulnerabilities in pip used to build the environment | 2026-12-15 15:37:31 | 2026-12-15 20:45:05 | 5.1 h |
| R8 Fonts and photos loaded from third-party sites | 2026-12-15 15:37:31 | 2026-12-15 20:32:25 | 4.9 h |
| R9 Cross-Origin-Embedder-Policy header missing | 2026-12-15 21:17:21 | 2026-12-15 21:18:11 | 1 min |

- **MTTR = total fix time / number of findings = 35.1 h / 9 = 3.9 h** (median 4.9 h).
- Honest note: the whole project was built in a few days, and fixes were planned steps of the same day. R2 and R9 were fixed within minutes of being found because they were one-line fixes, so they pull the mean down. In a real team, MTTR is measured in days and includes review and release.

### Defect density and severity

- **Before**: 9 confirmed real vulnerabilities in 1956 lines of Python = **4.60 per KLOC**.
- **After**: 0 open in 2290 lines = **0.00 per KLOC**. (Lines counted by Bandit, without blank lines and comments; the lab is included in both.)
- **CVSS v3.1 distribution of the real findings**: High 2, Medium 6, Low 1; High or Critical = 2/9 = **22.2%**.

### Before and after (continuous improvement)

| Measure | Before | After |
|---|---|---|
| Bandit alerts on the real app (outside the lab) | 1 | 1 (false positive) |
| pip-audit known vulnerabilities (environment) | 10 | 0 |
| Fuzzer: server errors (500) | 1 | 0 |
| Security headers present (of 6 checked) | 0 | 5 (HSTS is sent only on the real domain, by design) |
| ZAP baseline alert types | 13 | 6 |
| ZAP baseline Medium or High alert types | 3 | 0 |
| ZAP full scan alert types | not run | not run |
| ZAP full scan Medium or High alert types | not run | not run |
| Threat-model total risk (sum of L×I) | 248 | 91 (63.3% lower) |
| Open real findings | 9 | 0 |

