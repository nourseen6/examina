# CSS404 Secure Programming — Course Project Analysis

Sources: the assignment page (LMS, id 6568), Lectures 1–9, Tutorials 1–9, Labs 1, 2, 4, 5, 6 (Lab 3 = Lab 4, same file), Midterm Models A/B with answers.
Raw files: `course-materials/raw/` · Extracted text: `course-materials/text/`.

---

## 1. The project in one paragraph

Build a **browser-based web application** (frontend + backend + database) that **practically implements and demonstrates** every security concept from **Lectures 3–9**. Group of **4–10** with a leader. Pick one of 12 suggested systems or propose your own (needs instructor approval). Runs on **localhost** (public hosting not required). Any language/framework is allowed.

> Doctor's own closing line: the goal is "to demonstrate the practical implementation of secure programming principles, **rather than simply developing a functional or visually attractive web application**."
> → Don't spend time on a fancy UI. Spend it on security that can be proven.

**No deadline is shown on the assignment page** (only "Opened: 1 Dec 2026"). Confirm it with the doctor or TA.

---

## 2. Rubric (100%) — where the marks are

| Criterion | Weight |
|---|---|
| L3 Input Validation & Defensive Programming | 10% |
| L4 Buffer Overflow & Memory Safety | 10% |
| L5 Secure SDLC & Security Testing | 10% |
| L6 Secure Authentication & Crypto | 10% |
| L7 Secure File Handling & OS Security | 10% |
| L8 Web App Security & Injection Prevention | 10% |
| L9 Malware Prevention & Secure Resource Handling | 10% |
| Application functionality & integration | 10% |
| Technical documentation | 10% |
| Presentation, live demo, individual discussion | 10% |

**70% is security, split equally per lecture.** A weak lecture costs a full 10%; no single brilliant lecture makes up for it. Coverage comes first, polish second.

---

## 3. Minimum application requirements (all 13 must exist)

Browser UI · frontend+backend integration · database · registration & login · **user AND admin dashboards** · RBAC · CRUD · **search** · **secure file upload AND download** · sensitive data protection (encryption) · secure API endpoints · **security event logging** · error & exception handling.

---

## 4. Hidden requirements and traps (most groups will miss these)

1. **L4 C/C++ exercise.** If the app is written in Python, Java, Node or another memory-safe language, you must ALSO submit "a supplementary C/C++ memory safety exercise illustrating vulnerability prevention" **plus** memory-safety controls inside the app itself. Skip this and you lose a large part of 10%.
2. **"Screenshots alone are not sufficient evidence."** You need evidence that can be re-run: tests, tool outputs, logs, a live demo.
3. **21 test cases minimum, ≥3 per lecture (L3–L9)**, each with: ID, lecture, mechanism, description and input, expected result, actual result, Pass/Fail, evidence, corrective action. Failed tests must be fixed and retested; anything left unresolved must be explained.
4. **Two separate PDFs:** the Technical Report AND a separate Security Testing Report (test cases, vulnerability assessment, **tool outputs**, remediation, evidence).
5. **Each security section in the report needs:** explanation + source code + screenshots + practical evidence.
6. **The ZIP layout is fixed:** `CSS404_Group_XX_Project.zip` → `01_Source_Code`, `02_Database`, `03_Technical_Report.pdf`, `04_Security_Testing_Report.pdf`, `05_Project_Presentation.pptx`, `06_Group_Contributions.pdf`, `07_Security_Testing_Evidence`, `README.txt` (install, config, run, plus **demo accounts with fictional credentials**).
7. **Grading is individual.** Everyone is questioned on their own part, and grades can differ within the group. Each member needs real ownership of specific lectures.
8. **Ethics:** test only your own app on localhost. No real malware, no real personal data. Use fictional data and EICAR-style dummies only.
9. **L5 asks for SAST + DAST + SCA + "continuous security improvement".** A single scan doesn't count as improvement; you need a before→after history.
10. **L9 asks for "dependency verification" and "file or software integrity verification".** Most groups will skip both.

---

## 5. How this doctor thinks (patterns across lectures, labs and exams)

- **Python is his main teaching language.** Almost every example has a Python version, and the web examples are **Flask + Jinja2 + sqlite3**. Lab code is Python (standard library, `unittest`). C is used for memory safety. → **Python/Flask is the stack he reads most easily in the discussion.**
- **Vulnerable vs Secure pairs.** Every slide shows "Vulnerable Implementation → Secure Implementation". The labs use `legacy_*()` vs `safe_*()` routes. → Present every control as **before/after with the attack**.
- **Process: Define → Test → Analyze → Remediate → Verify** (Lab 5), and **Discover → Analyze → Remediate → Verify → Monitor** (L5 vulnerability management).
- **He loves security metrics with numbers.** L5 has 10 worked numerical examples, and midterm Q4 is all calculations:
  - Shift-left cost savings %
  - Attack-surface reduction % (endpoints removed or restricted)
  - Threat risk score = Likelihood × Impact (1–5), kept separate from CVSS
  - SAST detection rate = detected / confirmed
  - SAST + DAST combined coverage (count overlaps once)
  - False Positive Rate = FP / (FP + TN)
  - CVSS severity distribution (% High/Critical)
  - MTTR = total fix days / number of vulnerabilities
  - Defect density per KLOC
- **"A tool warning is a hypothesis until you verify it"** (Lab 5). He values **triaging false positives**, not just pasting scanner output.
- **Regression tests** (Lab 6: "add one additional test"). Unit tests are evidence, but "not proof the whole service is secure".
- **Threat model format (Lab 5 Ex.1):** testable security requirements + **abuse cases** + a **DFD with circled trust boundaries** + a STRIDE table (component, attacker action, impact, control) + an L×I score.
- **Each lecture ends with a "Course Project Milestone".** These are his own checklists for the project:
  - #3 input sources, allow-list rule per input, attacks prevented, rejection tests
  - #4 identify unsafe memory ops → explain exploit → fix with bounded APIs and safe integer math
  - #5 security baselines, threat model, SAST/DAST evidence, formal vulnerability assessment report
  - #6 bcrypt/PBKDF2, secure random tokens + HttpOnly, HTTPS for sensitive transfers
  - #7 validated, renamed, safely stored uploads · canonicalized, boundary-checked paths · lowest OS privilege
  - #8 zero SQL string concatenation · strict CSP · anti-CSRF on every state-changing POST · HSTS + X-Frame-Options
- **Exam style:** concepts + "identify the vuln and rewrite it securely" + calculations. Expect the same in the individual discussion ("why bcrypt and not SHA-256?", "why does HttpOnly not stop XSS?", "why is setting a freed pointer to NULL not enough?").

---

## 6. Rubric → implementation → tests (Python/Flask plan)

### L3 — Input Validation & Defensive Programming
| Requirement | How (Flask) |
|---|---|
| Client + server validation | HTML5 `pattern`/`maxlength` for UX; **server-side schema** (Pydantic/marshmallow) as the real gate |
| Allow-list | Regex allow-list per field (e.g. `^[A-Za-z0-9]{3,20}$`); a documented table of **every input source → rule** (Milestone #3) |
| Type/format/length/range | Typed schemas with min/max (age 0–120 style) |
| Reject malformed input | 400 + generic message, no echo of raw input |
| Secure exceptions | Global error handler: no stack traces or paths to users, full details only in server log |
| Injection prevention | Parameterized queries/ORM everywhere; no shell calls |
| Defensive principles | Fail-safe defaults, precondition checks, timeouts |

Tests: invalid username chars rejected · out-of-range number rejected · oversized field rejected · forced exception returns a generic error page.

### L4 — Buffer Overflow & Memory Safety
- **In the app:** byte-length caps (`len(s.encode())`), index/boundary checks on pagination and slicing, integer range checks before size math (`count <= MAX // item_size`), upload size and image-dimension caps (`MAX_DIM`, `MAX_BYTES` — straight from his slides), `with` context managers, no secrets in error output (memory disclosure).
- **Supplementary C exercise (mandatory for Python):** vulnerable vs fixed C (`strcpy`→`snprintf`, integer-overflow-checked `malloc` with `__builtin_mul_overflow`, use-after-free fix, over-read bounds check) compiled with `-fsanitize=address` and `-fstack-protector-strong -D_FORTIFY_SOURCE=2`, plus ASan output as evidence. This mirrors his Lab 4.

Tests: 10,000-char input rejected · page index −1 / huge number rejected · ASan catches overflow in the vulnerable C build and the fixed build passes.

### L5 — Secure SDLC & Security Testing
- Security requirements and abuse cases · DFD with trust boundaries · STRIDE table with L×I scores · assets list.
- **SAST:** Bandit + Semgrep. **SCA:** pip-audit. **DAST:** OWASP ZAP baseline against localhost.
- **Continuous improvement:** GitHub Actions running the scanners on every push; findings tracked as GitHub Issues (Discover→…→Monitor); a before/after table across versions.
- Formal vulnerability assessment report.

Tests: SAST flags a planted insecure pattern in a test branch · pip-audit fails the build on a known-vulnerable pinned version · ZAP baseline report with no High alerts on the final build.

### L6 — Authentication & Crypto
| Requirement | How |
|---|---|
| Registration and auth | Flask-Login or custom sessions |
| Password policy | Length 12+ and a check against a common-password list (he mentions HaveIBeenPwned) |
| Hash + salt | bcrypt or Argon2 (he names bcrypt/PBKDF2) |
| MFA | TOTP (pyotp) with a QR code |
| RBAC | Decorator `@require_role("admin")` on routes AND API |
| Session security | Regenerate the session ID on login (prevents fixation) · idle + absolute timeout · server-side invalidation on logout |
| Brute force | Flask-Limiter on login + lockout/backoff, logged |
| Encrypt sensitive data | AES-GCM (`cryptography` Fernet/AESGCM) on selected DB columns |
| Key management | Keys from env/secret file, never in code · key-version field for **rotation** |
| HTTPS + cookies | Local TLS (mkcert or self-signed) · cookies `Secure; HttpOnly; SameSite=Strict` |

Tests: wrong password ×N → 429/lockout · login without TOTP denied · user → admin route = 403 · old session ID rejected after login and after logout · DB dump shows ciphertext, not plaintext · cookie flags present.

### L7 — Secure File Handling & OS Security
- Extension allow-list + **magic-number check** + size cap · UUID rename · store **outside the web root**, served only through a controlled download route.
- Canonicalize with `os.path.realpath` and check the path stays inside the base dir (path traversal) · per-file owner checks (access permissions).
- Least privilege: the app runs as a **non-root user** (Docker `USER app`), the upload dir is not executable, files are created with mode 0600 (`umask 077`).
- Temp files via `tempfile.mkstemp`/`NamedTemporaryFile` (atomic, no TOCTOU) · `O_EXCL`-style creation.

Tests: `shell.php` renamed to `.jpg` rejected (magic bytes) · `../../etc/passwd` download returns 403/404 · user B can't download user A's file · oversized upload → 413.

### L8 — Web Security & Injection
- **Zero string-built SQL** (grep proof plus Semgrep rule) · no `os.system`; `subprocess.run([...], shell=False)` only if needed.
- Jinja2 autoescaping, context-aware encoding (HTML/attribute/JS/URL) · **strict CSP** (no inline scripts, nonces) · HSTS, X-Frame-Options, X-Content-Type-Options, Referrer-Policy (Flask-Talisman).
- CSRF tokens on every state-changing POST (Flask-WTF) + SameSite cookies.
- API: auth on every endpoint, object-level authorization, schema validation, **mass-assignment protection** (he mentions `{"is_admin": true}`), per-user rate limits.

Tests: `' OR '1'='1` in search returns no extra rows · stored `<script>` rendered as text and blocked by CSP · POST without a CSRF token → 400 · API with another user's ID → 403 · `is_admin:true` in JSON ignored.

### L9 — Malware Prevention & Resource Handling
- No `eval`/`exec`/`pickle` on untrusted data; `json`/`ast.literal_eval` only; `defusedxml` if XML is used.
- Uploaded files are never executed: non-executable storage, `Content-Disposition: attachment`, `X-Content-Type-Options: nosniff`.
- `with` blocks for files, DB connection pool with timeouts, guaranteed release in `finally`.
- Resource limits: `MAX_CONTENT_LENGTH`, request timeouts (gunicorn), rate limits, pagination caps, regex without catastrophic backtracking.
- **Dependency verification:** `pip install --require-hashes` from a hash-pinned lockfile + pip-audit.
- **Integrity verification:** SHA-256 of each upload stored at upload time and re-verified on download (tamper detection) · signed release artifact.

Tests: eval-payload in a config/import field treated as data · 50 MB body → 413 · tampered stored file detected on download · install fails if a dependency hash is changed.

---

## 7. Recommended stack

**Python 3.12 + Flask + PostgreSQL (Docker) + Jinja2**, with Flask-Login, Flask-WTF, Flask-Limiter, Flask-Talisman, bcrypt/argon2, pyotp, cryptography, pytest.

Why:
- The team knows Python, and it's the language the doctor teaches with, so the discussion is easier.
- Flask makes every control **explicit and explainable**. Django does a lot automatically, which is secure but harder to "show what you implemented".
- PostgreSQL in Docker lets you show **database least privilege** (the app's DB user can't DROP or ALTER). SQLite can't show that.
- Docker shows the app running as a **non-root user** with a non-executable upload volume (L7 least privilege).
- C (gcc + ASan) only for the L4 supplementary exercise.

---

## 8. Suggested split for a team of 4 (each person owns 1–2 lectures end-to-end)

| Member | Owns | Also |
|---|---|---|
| A | L3 Input validation + L8 Web/injection | Frontend forms, search |
| B | L6 Auth, MFA, sessions, crypto, RBAC | User and admin dashboards |
| C | L7 Files/OS + L9 Resources/integrity | Upload/download feature, Docker |
| D | L5 SDLC/testing/CI + L4 C exercise | Threat model, metrics, testing report |

Everyone writes their own report section and their own ≥3 test cases, so each person can defend their part in the individual discussion.

---

## 9. Where we can stand out (directions, not final ideas yet)

These follow the doctor's own teaching patterns, so they score marks rather than just looking nice:

1. **His metrics, computed on our own project.** Use our own test suite as ground truth to calculate: SAST detection rate, SAST+DAST combined coverage, FPR after triage, MTTR from GitHub Issues dates, defect density per KLOC, attack-surface reduction (endpoints), L×I risk scores. That's his exam material applied to a real codebase. Nobody else will do this.
2. **Executable test suite as the evidence.** The 21+ test cases are automated (pytest) and generate the Security Testing Report tables and evidence files on every run. This directly answers "screenshots alone are not sufficient", and the doctor can watch them pass live.
3. **Insecure baseline → secure final, measured.** Tag a deliberately naive v0 in git, scan v0 vs final with the same tools, and show the drop. That makes "continuous security improvement" concrete.
4. **L4 tied into the real app instead of a separate toy:** a small C file-header validator used by the upload pipeline, ASan-tested and fuzzed, with the Python side checking byte capacity before calling it. That's exactly his "send_to_c_api" slide. (Risky; needs a safe fallback.)
5. **Integrity chain:** SHA-256/HMAC per uploaded file verified on every download, a hash-pinned dependency install, and a signed release ZIP. That covers both L9 "verification" items most groups skip.
6. **DevSecOps pipeline** (GitHub Actions: Bandit, Semgrep, pip-audit, gitleaks, ZAP baseline, tests) with gates that fail the build. Matches L5 slides and Lab 5 Ex.6.

Next step: check what similar student projects usually look like, then propose 3 concrete project ideas (domain + differentiators + effort), and choose the repo name once an idea is picked.
