# eXamina: Security Testing Report

CSS404 Secure Programming, Alryada University for Science and Technology. Instructor: Dr. Abdelrahman Swalem.

| Name | Student ID | Lectures |
|---|---|---|
| Nourseen Tarek Mohamed (team leader) | 2301275 | L5, L6 |
| Malak Khaled Shetat | 2301244 | L3, L8 |
| Ahmed Ibrahim Shibl | 2301008 | L4, L9 |
| Moaz Mahmoud Elsayed | 2301304 | L7 |

**Contents:**
1. Scope and rules
2. Method
3. Tools
4. Test cases
5. Vulnerability assessment (real findings)
6. Tool outputs before and after
7. Security metrics
8. Failed tests and corrective actions
9. Evidence index
10. Limits of this testing

---

## 1. Scope and rules

- **Target:** eXamina on `https://localhost:8443`, from the code in this repository, and its Security Lab (`run.py --lab`).
- **Ethics:**
    - We tested only our own application, on our own machine.
    - All data is fictional, and no real malware was used. The "malicious" PDFs in the tests are harmless text that looks like active content.
    - ZAP ran inside Docker against a container on the same machine. Nothing was sent to any other host.
- **Two kinds of finding are kept apart:**
    - **Real findings** (`R1` to `R10`): problems in eXamina itself, found by our tools.
    - **Seeded flaws** (`S-L3-01` to `S-L9-01`): 11 vulnerabilities we planted on purpose in the Security Lab, labelled `SEEDED-<id>` in the code. They are the ground truth for measuring the tools (section 7). They never count as findings in eXamina.

## 2. Method

The method follows Lab 5: Define, then Test, then Analyze, then Remediate, then Verify.

1. **Define:**
    - Threat model with STRIDE and a Likelihood × Impact score (`03_Security/Threat-Model.pdf`).
    - Testable security requirements.
    - The table of every input source and its rule (`03_Security/Input-Sources.pdf`).
2. **Test:** automated tests for every lecture, plus scanners.
3. **Analyze:** every scanner alert is triaged as true positive, false positive or informational, with a reason ("a tool warning is a hypothesis until you verify it").
4. **Remediate:** each real finding is fixed in its own commit, and its fix time is recorded in `03_Security/findings.csv`.
5. **Verify:** each fix gets a regression test and a rescan. The **before** scan ran on commit `1b87bb4`. The **after** scan ran on the final code.

## 3. Tools

| Type | Tool | Version | What it checked | Run by |
|---|---|---|---|---|
| Unit and security tests | pytest | 9.2.0 | 86 security test cases, 177 runs | `03_Security/make_test_catalog.py` |
| SAST | Bandit | 1.9.4 | Python source (app and lab) | `bandit -r examina` |
| SCA | pip-audit | 2.10.1 | Pinned requirements and the whole environment | `pip-audit -r requirements.txt --require-hashes` |
| DAST | OWASP ZAP | 2.17.1 | Baseline scan (spider + passive rules), **signed in** as the demo student, lab on | `03_Security/scans/zap/run-zap.sh` |
| Fuzzing | Our seeded random fuzzer | seed 404, 120 cases per target | Every form, the JSON API, URL ids | `tests/test_fuzz.py` |
| Header check | curl | | Security headers on 3 pages | before and after `headers.txt` |
| Memory safety | gcc 13.3 + AddressSanitizer + UBSan | | The C exercise, 16 runs | `c_memory_safety/run_all.sh` |
| Supply chain | pip `--require-hashes` | 26.3.1 | A tampered hash must be refused | `03_Security/evidence/R6-hash-tamper-test.txt` |

**How the ZAP scan signs in:**
1. `login.py` signs in as the demo student inside the target container.
2. ZAP's replacer rule adds the session and CSRF cookies to every request.
3. ZAP already knows `csrf_token` as an anti-CSRF field name, so it refreshes the token.
4. `/logout` is excluded, so the scan does not sign itself out.

## 4. Test cases

Each test case below:
- is an automated pytest test (it can be re-run; it is not a screenshot);
- names the security mechanism it checks, the inputs it sends, and its actual result;
- links to the test function that holds the code, and to a finding where the test came from a fix.

**To re-run everything:**

```
cd 01_Source_Code
..\.venv\Scripts\python.exe -m pytest -q
```

<!-- include: generated/test-cases.md -->

## 5. Vulnerability assessment (real findings)

These are all the real findings, from detection to verification.
- **CVSS v3.1** is the worst-case technical score, computed with the official formula in `03_Security/cvss.py`.
- **Severity in our context** also weighs where eXamina runs: localhost only, fictional data, staff behind 2FA.

The two can differ, and that is expected. For example, R6 (unpinned dependencies) is High in CVSS, because a substituted package runs code. In our context it is Low, because nobody else installs this app. Lecture 5 asks to keep the risk score and CVSS separate for this reason.

<!-- include: generated/findings.md -->

## 6. Tool outputs before and after

### Bandit (SAST)
- **Before:** 6 alerts. 5 are in the lab (the seeded flaws: MD5, two hard-coded secrets, SQL built from strings, `eval`). 1 is real: the demo password in `seed.py` (R1).
- **After:** the same 5 lab alerts, plus 1 new alert. The new one is `DEMO_PASSWORD_FILE = "demo-password.txt"`, a **file name** that Bandit read as a password. We triaged it as a false positive (R10) and marked it `# nosec B105` with the reason.
- With the lab excluded, Bandit now reports nothing (test TL5_01).
- Full outputs: `03_Security/scans/{before,after}/bandit.txt`.

### pip-audit (SCA)
- **Before:** the pinned requirements were clean, but the environment had **10 known vulnerabilities in pip 25.3** (R7).
- **After:** 0 in the requirements and 0 in the environment. Every dependency is now pinned with SHA-256 hashes, and a tampered hash is refused (R6).

### Fuzzer
- **Before:** one **500 error**. `/exams/99999999999999999999999` overflowed SQLite's integer (R2).
- **After:** 6 of 6 fuzz targets pass, with no 500 at all.

### Security headers
- **Before:** none of the 6 checked headers were sent, and the `Server` header gave the Werkzeug and Python versions.
- **After:** 5 of 6 are sent, and the `Server` header only says `eXamina`. HSTS is sent only on a real domain, by design (TL8_10b).

### OWASP ZAP (DAST): baseline, signed in

Every alert type ZAP raised, before and after, with our verdict:

<!-- include: generated/zap-triage.md -->

The first after-scan pass still raised 7 alert types. One of them was real: the COEP header was missing (R9). It was fixed, and the scan was run again. That first pass is kept in `03_Security/scans/after/zap/pass-1-found-R9/`.

### OWASP ZAP (DAST): full scan with active attacks

**Not completed.** We tried the full scan (active attacks on every parameter: SQL injection, XSS, path traversal, injection) on the night of 15 December. The first run produced no output for 45 minutes and was stopped by its time limit. The second could not start, because the Docker engine on our machine failed (`500 Internal Server Error` from the Docker API).

So:
- The **DAST detection rate on the seeded flaws is not reported** (section 7 says "not run"), rather than guessed.
- The same attacks are covered by our own tests, which send them to the real pages:
    - SQL injection: TL8_01, TL8_02
    - XSS: TL8_03, TL8_04
    - path traversal: TL7_04, TL7_06
    - oversized and malformed input: the fuzzer, TL4_03, TL4_04
- The kit to run it is ready: `03_Security/scans/zap/run-zap.sh <source> <output> full`.

## 7. Security metrics

<!-- include: generated/metrics.md -->

## 8. Failed tests and corrective actions

A test that never failed has proved little. These are the times our tests or scans failed, and what we did about each one.

| When | What failed | Cause | Corrective action | Retest |
|---|---|---|---|---|
| Step 3 | TL9_04: an account the admin had disabled could still sign in | Sign-in and the session check did not look at `is_active` | Sign-in refuses a disabled account, and `load_session` ends its open sessions on the next request | TL9_04 passes |
| Before scan | Fuzzer: `/exams/99999999999999999999999` returned **500** | Python's unbounded int passed to SQLite (`OverflowError`) | `BoundedIntConverter` caps URL integers at 2³¹−1, so a bigger number returns 404 (R2) | TL4_03 + fuzzer |
| Step 4 | TL7_04 failed on the file name `__init__.pdf` | Our own display-name rule correctly refuses a leading `_`; the test input was wrong | Test input corrected to `exam-paper.pdf` | TL7_04 passes |
| Step 5 | TL6_14 (fixation) after CSRF was added | Test harness: the test client computed the CSRF token from a session that had already been deleted at sign-out | The test client treats a deleted session as no session, like a real browser page | TL6_14 passes; 143 of 143 |
| Step 5 | Live check: pages loaded without any CSS after the first visit | HSTS on localhost with a self-signed certificate makes the browser refuse the site | HSTS is sent only on the real domain | TL8_10b |
| Step 5 | Live check: every colour and font was missing | Removing the Google Fonts link left half of an `@import` line, which broke the `:root` block | Line fixed; regression test on the stylesheet | `test_fonts_and_photos_are_local_and_the_stylesheet_is_intact` |
| Step 6 | C check `01-vuln-attack-asan` expected ASan but saw a fortify abort | Ubuntu's gcc turns `_FORTIFY_SOURCE` on by default, so glibc caught the overflow before ASan | The ASan build uses `-U_FORTIFY_SOURCE`; the hardened build keeps fortify, and both results are shown | 16/16 |
| After scan | ZAP: Cross-Origin-Embedder-Policy missing | Header not in our list | Added `require-corp` (R9) | TL8_10 + ZAP rescan |
| After scan | Bandit: a new B105 alert | False positive (a file name) | Triaged, `# nosec` with the reason (R10) | TL5_01 |

**Unresolved items:** none. The accepted residual risks, with reasons, are in the threat model, section 7.

## 9. Evidence index

| Evidence | Path |
|---|---|
| Test results (JUnit XML, every run) | `03_Security/evidence/test-results.xml` |
| Findings log (detected, fixed, how) | `03_Security/findings.csv` |
| Before-scan outputs (Bandit, pip-audit, fuzzer, headers, ZAP) | `03_Security/scans/before/` |
| After-scan outputs | `03_Security/scans/after/` |
| ZAP HTML / JSON / Markdown reports | `03_Security/scans/{before,after}/zap/` |
| Hash tamper test (R6) | `03_Security/evidence/R6-hash-tamper-test.txt` |
| C exercise outputs (ASan, fortify, the answer-key leak) | `03_Security/evidence/c_memory_safety/` |
| Scripts that compute every number in this report | `03_Security/make_test_catalog.py`, `metrics.py`, `cvss.py` |

## 10. Limits of this testing

- **What ZAP covered.** ZAP scanned as a student. The instructor and admin pages need two-step verification, which an automated scanner cannot complete. Those pages are covered by our tests instead: RBAC, IDOR, CSRF and validation tests sign in as staff.
- **No active DAST scan.** Only the ZAP baseline scan completed (section 6). Active attacks were tested by our own test cases instead of by ZAP.
- **Logic flaws.** Some seeded flaws are logic flaws, such as trusting a hidden form field or a missing lower bound. No scanner found them. This is the main lesson of the detection-rate numbers: **tools find patterns, people and tests find intent.**
- **MTTR.** The MTTR numbers come from a project built in a few days. They show the process works; they are not a forecast for a real team.
