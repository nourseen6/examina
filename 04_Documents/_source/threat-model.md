# eXamina Threat Model

CSS404 Secure Programming, Lecture 5 (Secure SDLC). Format follows Lab 5, Exercise 1: assets, actors,
data flow with trust boundaries, abuse cases, a STRIDE table with a Likelihood × Impact score, and
testable security requirements. Every control names the code that implements it and the test that
proves it.

Scores: **Likelihood (L)** and **Impact (I)** from 1 (low) to 5 (high). **Risk = L × I** (1 to 25):
**High** 15 or more, **Medium** 8 to 14, **Low** 7 or less. The inherent risk is before the control; the
residual risk is after it. The risk score is kept separate from CVSS (CVSS rates one bug, this
rates a threat to our system).

## 1. Assets

| # | Asset | Why it matters | Where it lives |
|---|---|---|---|
| A1 | Exam questions before the start time | A leak lets students prepare the answers | `questions.content`, AES-256-GCM |
| A2 | Answer keys | A leak is a full cheat | `questions.answer_key`, encrypted separately, never sent to a browser |
| A3 | Student answers and submissions | The basis of every grade | `answers`, `attempts` + signed receipt |
| A4 | Grades and released results | The final outcome | `attempts.score`, release flag per exam |
| A5 | Accounts, passwords, 2FA secrets | Taking over an instructor = A1 to A4 | `users` (bcrypt), `totp_secret` (AES-GCM) |
| A6 | Session tokens | A stolen token = a stolen account | Browser cookie; only the SHA-256 is stored |
| A7 | Uploaded files (exam papers, answer sheets) | Integrity, confidentiality, malware entry point | `instance/uploads`, random names, SHA-256 checked |
| A8 | Keys and secrets | Unlock A1, A2, A5, A6 | `instance/keys` (data and signing keys), `SECRET_KEY` |
| A9 | Security log | Evidence and detection | `security_events` |
| A10 | Availability around exam time | A down platform during an exam is an incident | Rate limits, size limits, bounded inputs |

## 2. Actors

| Actor | Trust | Goal if malicious |
|---|---|---|
| Anonymous visitor | None | Sign in as someone, register as staff, crash the site |
| Student | Low: their own data only | Read questions early, see the key, change answers after the bell, see others' grades |
| Instructor | Medium: their own exams only | Change another course's exam or grades |
| Admin | High, but no exam content | Disable accounts; must not silently change grades |
| Attacker's website | None, but runs in the victim's browser | CSRF, clickjacking, stealing data via XSS |
| Someone with a copy of the database file | None | Read questions, keys, password hashes |

## 3. Data flow and trust boundaries

```
  (TB1: Internet / browser  ->  server)          (TB3: app  ->  file system)
  +-----------+   HTTPS + __Host- cookie   +---------------------+   random names, 0600   +------------------+
  |  Browser  | ------------------------>  |  Flask app          | ---------------------> | instance/uploads |
  | student / | <------------------------  |  (validation, RBAC, |                        +------------------+
  | staff     |   HTML + CSP + headers     |   CSRF, rate limit) | ----+                  +------------------+
  +-----------+                            +---------------------+     |  keys read only  | instance/keys    |
        ^                                     |            |           +----------------> | (outside the DB) |
        | (TB0: other sites in the same       |            |                              +------------------+
        |  browser: CSRF, framing, XSS)       |            |  (TB2: app -> database)
  +-----------+                               |            v  parameterized SQL only
  | Attacker  |                               |      +-----------+   encrypted columns
  | website   |                               |      |  SQLite   |   (questions, keys, TOTP)
  +-----------+                               |      +-----------+   read-only connection
                                              |                      for admin reports
                                              v
                                       security_events (append-only log)
```

| Boundary | What crosses it | Main controls |
|---|---|---|
| **TB0** Other site → our pages in the same browser | Forged requests, frames, injected script | CSRF token bound to the session, `SameSite`, CSP with no inline script, `frame-ancestors 'none'` |
| **TB1** Browser → server | Every request: form fields, JSON, URL parts, cookies, files | HTTPS, allow-list validation, size limits, server-side RBAC and ownership checks, rate limits |
| **TB2** App → database | Queries | Parameters only (`?`), CHECK constraints, encrypted sensitive columns, read-only connection for reports |
| **TB3** App → file system | Uploads, keys | Random stored names, no user path parts, `os.replace` inside one folder, mode 0600, integrity hash |

## 4. Abuse cases

| # | As a ... I want to ... | Prevented by | Test |
|---|---|---|---|
| AC1 | student, open exam 7 of another course by changing the URL | Ownership in every query (`exam_for_student`), 404, `idor_blocked` log | TL6_22, TL6_23 |
| AC2 | student, read the answer key from the page source or the API | Key never leaves the server; the room never decrypts it | TL6_24, TL6_34 |
| AC3 | student, keep answering after the bell by stopping the JS timer | Server clock decides; API answers 409 after the end | TL6_27, TL6_28 |
| AC4 | student, submit twice to get a second try | `UNIQUE` attempt + `submitted_at IS NULL` in the update | TL6_29 |
| AC5 | student, change my score and claim the system did it | HMAC-signed receipt over the canonical answers | TL6_30, TL6_31 |
| AC6 | visitor, register myself as an instructor | Role never taken from the form; staff are created by the admin | TL3_05 |
| AC7 | attacker, guess a password by trying many | Lockout after 5 failures + rate limit per IP + logging | TL6_07, TL6_08, TL6_09 |
| AC8 | attacker, reuse a session token from before login | New token at every sign-in; old one deleted | TL6_14 |
| AC9 | attacker's site, make the instructor's browser publish or delete an exam | CSRF token in every POST, 400 + `csrf_rejected` | TL8_05 to TL8_08 |
| AC10 | student, inject `<script>` into a question or my name | Jinja auto-escape, no `|safe` on user data, strict CSP | TL8_03, TL8_04, TL8_11 |
| AC11 | student, upload a "PDF" that is really HTML or JavaScript | Magic bytes, active-content scan, served as attachment + sandbox CSP | TL7_01, TL7_02, TL9_05, TL7_11 |
| AC12 | student, download `../../instance/keys/data_v1.key` | Stored names are random hex; the path is rebuilt and checked | TL7_04, TL7_06 |
| AC13 | someone with the DB file, read the questions and answers | AES-256-GCM per exam, keys outside the DB | TL6_32, TL6_33 |
| AC14 | attacker, crash the server with a huge number or body | Bounded ints in URLs (R2), 5 MB request cap, 1 KB JSON cap | fuzzer, TL4_02, TL9_01, TL9_07 |

## 5. STRIDE

| # | STRIDE | Component | Attacker action | Impact | Control (code) | L×I before | L×I after |
|---|---|---|---|---|---|---|---|
| T1 | **S**poofing | Sign-in | Password guessing, credential stuffing | Account takeover (A5) | bcrypt cost 12, lockout, per-IP rate limit, generic error (`auth.py`, `passwords.py`) | 4×5 = **20 High** | 2×5 = **10 Medium** |
| T2 | **S**poofing | Staff sign-in | Stolen instructor password | Exam and grade control | TOTP 2FA required for staff (`totp.py`) | 3×5 = **15 High** | 1×5 = **5 Low** |
| T3 | **S**poofing | Session | Fixation, theft from the cookie or the DB | Account takeover | `__Host-`, Secure, HttpOnly, SameSite; rotation; only the SHA-256 is stored | 3×5 = **15 High** | 1×5 = **5 Low** |
| T4 | **T**ampering | Answers API | Answer after the end, for another attempt, with bad types | Unfair grade | Server time, ownership, exact JSON shape, `bool` rejected (`routes/exam.py`) | 4×4 = **16 High** | 1×4 = **4 Low** |
| T5 | **T**ampering | Grades | Change a score in the DB or the receipt | Wrong final grade | Server-side grading, HMAC receipt checked on every view, `receipt_mismatch` = critical | 2×5 = **10 Medium** | 1×5 = **5 Low** |
| T6 | **T**ampering | Database | SQL injection through search or forms | Everything | Parameterized SQL only, LIKE escape, read-only connection for reports | 3×5 = **15 High** | 1×5 = **5 Low** |
| T7 | **T**ampering | Browser (TB0) | CSRF: forged publish, delete, submit | Unwanted state changes | HMAC CSRF token bound to the session (`web_security.py`) | 3×4 = **12 Medium** | 1×4 = **4 Low** |
| T8 | **T**ampering | Dependencies | A substituted package on install | Code execution in the server | Pinned versions + `--require-hashes`, pip-audit | 2×5 = **10 Medium** | 1×5 = **5 Low** |
| T9 | **R**epudiation | Submission | "I submitted on time, the system lost it" | Disputes | Signed receipt with code and time; `security_events` log | 3×3 = **9 Medium** | 1×3 = **3 Low** |
| T10 | **R**epudiation | Staff actions | "I did not publish or release that" | No accountability | Every publish, release, disable, upload is logged with user and IP | 2×3 = **6 Low** | 1×3 = **3 Low** |
| T11 | **I**nformation disclosure | Exam room | Read questions early or the key | Cheating (A1, A2) | Phase check on the server, key never decrypted in the room | 4×5 = **20 High** | 1×5 = **5 Low** |
| T12 | **I**nformation disclosure | Object IDs | IDOR on exams, results, files | Others' data | `AND owner` in every query, 404 not 403 | 4×4 = **16 High** | 1×4 = **4 Low** |
| T13 | **I**nformation disclosure | DB file / backup | Copy of `examina.db` | Questions, keys, TOTP secrets | AES-256-GCM columns, keys in `instance/keys`, purpose binding | 2×5 = **10 Medium** | 1×3 = **3 Low** |
| T14 | **I**nformation disclosure | Errors and headers | Stack traces, version banner | Easier targeted attacks | Debug off, generic error pages, `Server: eXamina` (R4) | 3×2 = **6 Low** | 1×2 = **2 Low** |
| T15 | **I**nformation disclosure | Browser | XSS stealing page data | Data theft, actions as the victim | Auto-escape + CSP `script-src 'self'`, no inline code | 3×4 = **12 Medium** | 1×4 = **4 Low** |
| T16 | **D**enial of service | Any endpoint | Huge bodies, huge numbers, floods | Site down during an exam | 5 MB cap, 1 KB JSON cap, bounded ints, rate limits | 3×4 = **12 Medium** | 2×3 = **6 Low** |
| T17 | **D**enial of service | Uploads | Many or huge files | Disk full | 4 MB per file, one file per kind (replaced), streamed in chunks | 3×3 = **9 Medium** | 1×3 = **3 Low** |
| T18 | **E**levation of privilege | Roles | Student reaches instructor or admin pages | Full control | `@role_required` on every staff route; role only from the DB | 3×5 = **15 High** | 1×5 = **5 Low** |
| T19 | **E**levation of privilege | Uploads | Uploaded file runs as code | Server or browser takeover | Never executed, random `.pdf` name, attachment + `CSP sandbox`, nosniff | 2×5 = **10 Medium** | 1×5 = **5 Low** |
| T20 | **E**levation of privilege | Server code | `eval`, shell, pickle on user data | Remote code execution | None of them in the app (Bandit clean outside the lab) | 2×5 = **10 Medium** | 1×5 = **5 Low** |

**Summary.** Before the controls: 8 High, 10 Medium, 2 Low. After: 0 High, 1 Medium (T1, because password
guessing can never be fully stopped, only slowed and detected), 19 Low. Total risk score 248 → 91, a 63.3% reduction.

## 6. Testable security requirements

Each requirement is written so that a test can pass or fail it.

| # | Requirement | Verified by |
|---|---|---|
| SR1 | Every input is checked against an allow-list and a maximum length on the server; a failure returns 400 and changes nothing | TL3_04, TL3_07, TL3_08, fuzzer |
| SR2 | No user reaches an object they do not own; the answer is 404 and an `idor_blocked` event | TL6_22, TL6_23, TL7_08 |
| SR3 | Passwords are stored with bcrypt (cost 12) and a unique salt; staff need TOTP | TL6_01, TL6_05, TL6_06, TL6_18, TL6_19 |
| SR4 | Every state-changing request needs a valid CSRF token | TL8_05 to TL8_08 |
| SR5 | Every response carries CSP (no inline script), X-Frame-Options DENY, nosniff, Referrer-Policy | TL8_10, TL8_11, ZAP |
| SR6 | Questions and answer keys are unreadable in the database file | TL6_32 to TL6_34 |
| SR7 | Answers after the end time are refused by the server whatever the browser shows | TL6_27, TL6_28 |
| SR8 | An uploaded file is accepted only if it is a real PDF without active content, under 4 MB, and is never served inline | TL7_01, TL7_02, TL7_03, TL9_05, TL7_11 |
| SR9 | Any number from a URL, form or JSON outside its range is rejected without a 500 | TL4_01, TL4_02, fuzzer (R2), TL9_07 |
| SR10 | Dependencies install only with matching hashes, and have no known vulnerabilities | R6 evidence, pip-audit |
| SR11 | Security events (failed sign-in, lockout, IDOR, CSRF, bounds, receipt mismatch, upload) are logged without secrets | TL9_02, and the log checks inside TL6_07, TL8_05, TL4_02 |

## 7. Residual risks we accept (and why)

| Risk | Why it is accepted here | What production would add |
|---|---|---|
| Password guessing slowed, not impossible (T1) | Lockout and rate limits are the course scope | Breached-password check (HIBP k-anonymity), CAPTCHA after failures |
| Keys on the same machine as the DB (T13) | A single local server for the course | A KMS or Vault, key rotation (the `v1:` prefix is ready for it) |
| Werkzeug development server | Local demo only | gunicorn or waitress behind nginx with a real certificate and HSTS |
| A student can still use a second device during the exam | Proctoring is outside a web app | Lockdown browser or live proctoring |
| Rate limits are in memory | One process | Redis-backed limits shared by all workers |
