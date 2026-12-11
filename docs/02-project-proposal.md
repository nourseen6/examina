# Nazaha (Ù†Ø²Ø§Ù‡Ø©) â€” Secure Online Examination Platform

*Nazaha* is Arabic for **integrity**: integrity of exams, and the "I" in the CIA triad.
Tagline: **Exams you can trust.**

CSS404 Secure Programming Â· course project proposal
Suggested project #10 from the assignment list ("Secure Online Examination System"), so **no instructor approval is needed** for the topic.

---

## 1. Why this project and not banking or hospital

| | Banking / Hospital | **Online Exam (chosen)** |
|---|---|---|
| How common | Very common. Many Flask "secure bank" and "secure hospital" repos exist on GitHub, and most groups will pick these | Much less common as a *security* project |
| Fit with the doctor | He uses banking examples | **He writes and grades exams himself.** The threats are things he lives with: leaked papers, changed grades, "I submitted on time!" |
| Story for the threat model | Generic | **Every STRIDE letter maps to a real feature** (section 3) |
| All 13 minimum requirements | Yes | Yes: roles, CRUD, search, uploads, sensitive data, API, logging |

The domain isn't what makes it innovative. What does: **every security control solves an exam problem the doctor already recognizes, and we prove each one with numbers.**

---

## 2. What the app does (simple, on purpose)

**Roles:** Student Â· Instructor Â· Admin

- **Instructor:** create, edit and delete exams and questions (MCQ + one essay/file-answer question), schedule start/end times, grade essays, publish results, search students and submissions.
- **Student:** see upcoming exams, take an exam inside its time window, upload an answer file (PDF/PNG/JPG), get a **submission receipt**, see published grades, download their graded file.
- **Admin:** manage users and roles, view the security event log, view the **Security Evidence Center** (section 4).

The UI stays plain on purpose. The doctor wrote that the goal is security, not "a visually attractive web application".

---

## 3. The STRIDE story â€” one feature per threat

| STRIDE | Real exam threat | Our control (and its lecture) |
|---|---|---|
| **S**poofing | Someone logs in as an instructor and edits grades | bcrypt passwords, **TOTP MFA required for instructors and admins**, rate-limited login, session regeneration (L6) |
| **T**ampering | A grade gets changed after publishing | **Tamper-evident grade ledger:** every grade change is appended to a hash chain (each entry holds the previous entry's hash, signed with HMAC). One "Verify ledger" click shows whether any row was altered, and who changed what and when (L6 crypto, L9 integrity) |
| **R**epudiation | "I submitted on time, the system lost it!" | **Signed submission receipt:** the server signs (submission ID, SHA-256 of the answers or file, server timestamp). The student keeps it, and anyone can verify it later (L6 digital signatures, L9 integrity verification) |
| **I**nformation disclosure | The exam paper leaks before the exam | **Sealed exam papers:** questions are stored AES-GCM encrypted and only decrypted and served after the scheduled start time. Answers and grades are encrypted at rest, with keys in env/secret files plus key rotation (L6 key management) |
| **D**enial of service | The server collapses at 9:00 when everyone starts | Request size limits, upload caps, per-user rate limits, pagination caps, DB connection pool with timeouts (L9) |
| **E**levation of privilege | A student sends `"role":"instructor"` or opens `/admin` | Server-side RBAC on every route and API, object-level checks (your own submissions only), mass-assignment protection (L6, L8) |

> **Honest limit (say this in the report before the doctor asks):** a sealed paper protects against a database leak and early access, **not** against a fully compromised server, because the server holds the key. That's the kind of nuance he rewards.

---

## 4. Signature feature: the Security Evidence Center

An admin-only page in the app and the thing that makes our demo different:

1. **Run the security test suite live.** The 21+ attack test cases (pytest) run against the app, and each lecture shows Pass/Fail. In the discussion the doctor can watch an SQL injection, XSS, path traversal, CSRF and brute-force attempt get blocked live. This answers "screenshots alone are not sufficient."
2. **The doctor's own metrics, computed on our code** with his Lecture 5 formulas:
   - SAST detection rate (Bandit/Semgrep findings vs our confirmed vulnerabilities as ground truth)
   - SAST + DAST combined coverage (overlaps counted once)
   - False Positive Rate after triage, FP / (FP + TN)
   - MTTR from GitHub Issue open/close dates
   - Defect density per KLOC
   - Attack-surface reduction % (public endpoints before vs after)
   - Likelihood Ã— Impact risk scores for the STRIDE table
3. **v0 vs final.** We tag a naive, insecure v0 in git, scan both with the same tools, and show the drop: "continuous security improvement" as a graph, not a sentence.
4. **Ledger and receipt verification:** buttons that check the grade hash chain and verify any submission receipt.

The test results also **generate the Security Testing Report tables and evidence files automatically**, so documentation and code stay consistent.

---

## 5. Coverage of every lecture (rubric check)

| Lecture | Where it lives in Nazaha |
|---|---|
| **L3** Input validation | Allow-list schemas for every input (usernames, exam titles, scores 0â€“100, time windows, search), client + server validation, generic error pages, input-source table (Milestone #3) |
| **L4** Memory safety | In the app: byte-length caps, score/points **integer range checks** (total marks can't overflow or go negative), pagination bounds, **image dimension + byte caps on uploaded scans** (his own slide example). Plus a **C supplementary exercise themed on our app**: a vulnerable vs fixed C "answer-file header parser" and "score aggregator" (`strcpy`â†’`snprintf`, checked multiplication, use-after-free fix, over-read check) built with ASan and `-fstack-protector-strong` |
| **L5** SDLC & testing | Security requirements + abuse cases, DFD with trust boundaries, STRIDE table (section 3), GitHub Actions pipeline: Bandit + Semgrep (SAST), pip-audit (SCA), OWASP ZAP baseline (DAST), gitleaks, pytest security suite with gates. Issues track Discoverâ†’Analyzeâ†’Remediateâ†’Verifyâ†’Monitor. Metrics (section 4) |
| **L6** Auth & crypto | bcrypt, password policy + common-password check, TOTP MFA, RBAC, session regeneration + idle/absolute timeout + logout invalidation, login rate limit + lockout, AES-GCM encryption, signatures + HMAC, keys outside code + rotation, local HTTPS, `Secure; HttpOnly; SameSite=Strict` cookies |
| **L7** Files & OS | Answer-file upload: extension allow-list + magic bytes + size cap, UUID names, storage outside the web root, download only through an authorized route, `realpath` path-traversal checks, owner-only access, `mkstemp` temp files, Docker non-root user, non-executable upload volume, 0600 file permissions |
| **L8** Web security | Parameterized queries only (no string-built SQL), Jinja2 autoescape + context-aware encoding, strict CSP with nonces, CSRF tokens on every POST, HSTS / X-Frame-Options / nosniff, API auth + object-level authz + schema validation + rate limits, mass-assignment protection |
| **L9** Malware & resources | No eval/exec/pickle on input, safe JSON parsing, uploaded files never executed (`attachment` + nosniff), `with`/`finally` resource handling, request/time limits, **hash-pinned dependencies** (`--require-hashes`) + pip-audit, **file integrity**: SHA-256 stored at upload and checked at download, signed release ZIP |

All 13 minimum requirements are covered: UI, frontend+backend, PostgreSQL, register/login, student/instructor/admin dashboards, RBAC, CRUD (exams/questions/users), search, upload/download, encryption, secure API, security event log, error handling.

---

## 6. Stack

Python 3.12 Â· Flask Â· PostgreSQL (Docker, least-privilege DB user) Â· Jinja2 Â· Flask-Login Â· Flask-WTF Â· Flask-Limiter Â· Flask-Talisman Â· bcrypt Â· pyotp Â· cryptography Â· pytest Â· GitHub Actions Â· C (gcc + ASan) for the L4 exercise.

---

## 7. Team split (4 members)

| Member | Owns end-to-end | Feature |
|---|---|---|
| A | L3 + L8 | Exam/question CRUD, search, forms, CSP/CSRF/headers, API |
| B | L6 | Auth, MFA, sessions, RBAC, encryption, sealed papers, keys |
| C | L7 + L9 | Uploads/downloads, file integrity, Docker hardening, resource limits, receipts |
| D | L5 + L4 | Threat model, CI pipeline, test suite, Evidence Center, metrics, C exercise, testing report |

The grade ledger is shared by B (crypto) and C (integrity). Each member writes â‰¥3 test cases for their own lectures and defends them individually.

---

## 8. Scope control (so we finish)

- **Must have:** everything in section 5 + receipts + grade ledger + test suite + CI + metrics table in the report.
- **Should have:** Evidence Center page in the app (otherwise the metrics live only in the report).
- **Nice to have:** charts for v0 vs final, signed release ZIP.
- **Out of scope:** webcam proctoring, plagiarism detection, real email/SMS, public hosting.

---

## 9. Exam integrity (anti-cheating)

Goal: make cheating **hard, detectable and traceable**. No software can stop a phone under the desk, so we never claim "impossible to cheat". We claim: *every cheating path we can control is blocked, and the rest is detected and logged.*

| Cheating path | Control | Type |
|---|---|---|
| Sharing answers with a friend | Per-student **randomized question selection, order and option order** (seeded per student) | Prevent |
| Seeing the answer key in the browser | Correct answers **never leave the server**; questions are fetched one page at a time | Prevent |
| Opening the exam early or late | **Server-side timer**: answers outside the window are rejected, whatever the browser clock says | Prevent |
| A friend logs in from another device | **One active exam session per student**: a second login locks the attempt and alerts the instructor | Prevent + detect |
| Taking the exam from home during an in-hall exam | Optional **exam access code** announced in the hall, and/or an **IP allow-list** for the lab network | Prevent |
| Leaking questions by screenshot | Faint **per-student watermark** (student ID + time) over the questions, so any leaked screenshot points to its source | Deter + trace |
| Switching tabs, copy/paste, leaving fullscreen | Browser events logged as **integrity events** with timestamps; the instructor sees a per-student integrity report | Detect |
| Changing answers after submit / disputing submission | Signed submission receipt + grade ledger (section 3) | Prevent + prove |

Integrity events are **evidence for the instructor, not automatic punishment**. Browser events can be faked or triggered innocently, and the report says so.

---

## 10. UI and brand

- **Look:** calm, academic, professional, nothing like a default template. Royal blue taken from the RST logo as the primary color, warm off-white "paper" background, deep ink text, one amber accent reserved for timers and warnings.
- **Type:** a serif for headings (academic feel) + a clean sans for UI text + monospace for receipts and hashes.
- **Brand:** the Nazaha wordmark + the RST university logo on the login page and header, with the footer line "A student project at Alryada University for Science and Technology (RST)". We never present it as the university's official system.
- **Ease of use:** one clear primary action per page; the exam screen is distraction-free (big timer, question navigator, autosave indicator); every error explains what to do next; works on laptop and phone; keyboard accessible.
- **Screens:** Login (+ MFA), student dashboard, exam lobby, exam room, submission receipt, results; instructor dashboard, exam builder, grading, integrity report; admin users and roles, security event log, Security Evidence Center.

---

## 11. Repo

`nourseen6/nazaha`, **private** until grading is finished. Academic integrity: other groups must not be able to copy it. Make it public later if the faculty wants to use it.

