# eXamina: Technical Report

CSS404 Secure Programming, Alryada University for Science and Technology. Instructor: Dr. Abdelrahman Swalem.

| Name | Student ID | Owns lectures |
|---|---|---|
| Nourseen Tarek Mohamed (team leader) | 2301275 | L5 Secure SDLC and testing, L6 Authentication and cryptography |
| Malak Khaled Shetat | 2301244 | L3 Input validation, L8 Web security |
| Ahmed Ibrahim Shibl | 2301008 | L4 Memory safety, L9 Malware and resources |
| Moaz Mahmoud Elsayed | 2301304 | L7 File handling |

**Contents:**
1. Overview
2. Architecture
3. Features
4. Security by lecture (L3 to L9)
5. The Security Lab
6. How to run and verify
7. Related documents

---

## 1. Overview

**eXamina** is a web platform for online university exams. It has three roles:

| Role | What they do |
|---|---|
| **Student** | Sees their exams, enters only inside the time window, answers multiple-choice questions with autosave, uploads a PDF answer sheet, and gets a **signed receipt** |
| **Instructor** | Creates exams, adds questions, attaches a PDF handout, and reviews attempts with an integrity check on every receipt |
| **Administrator** | Manages users and roles, and reads the security event log |

The idea behind the project: an exam platform has to answer the questions that come *after* the exam.
- *Was the paper seen early?* Questions are encrypted at rest and only reach a student inside the window.
- *Did the student submit on time?* The server's clock decides, not the browser.
- *Was a grade changed later?* Every receipt is signed, and the instructor's results page re-checks all of them.

**Stack:** Python 3.14, Flask 3.1, SQLite, bcrypt, `cryptography` (AES-256-GCM, HMAC-SHA-256), pyotp (TOTP), and Flask-Limiter. A small C program for the memory-safety exercise. HTTPS on `localhost:8443` with a certificate made at first start.

**Size:** 2,397 lines of Python in the app (29 modules, 33 routes), 31 templates, and 86 security test cases.

![The landing page](img/landing.png)

## 2. Architecture

```
            Browser (student / instructor / admin)
                 |  HTTPS only, strict CSP, CSRF token on every POST
  ============== TB1: Internet -> application ==============
                 |
   run.py  ->  Flask app (examina/__init__.py: create_app)
                 |
     before every request                 after every request
     auth.load_session  (who is it?)      web_security.add_headers (CSP, XFO, ...)
     web_security.check_csrf              auth.update_cookie (sliding expiry)
     Flask-Limiter (rate limits)
                 |
     routes/  public | auth | dashboard | exam | instructor | admin
                 |
     core:  validation.py   (every input, allow lists, limits)
            passwords.py    (policy, bcrypt)
            crypto.py       (AES-GCM with purpose binding, HMAC)
            exams.py        (time window, encrypted questions, grading, receipts)
            files.py        (PDF upload / download)
            security_log.py (security events)
                 |
  ============== TB2: application -> storage ==============
     instance/examina.sqlite3    (parameterized queries only, CHECK constraints)
     instance/keys/              (data key, signing key; outside the code, git-ignored)
     instance/uploads/           (random names, outside the web folder)

  Security Lab (run.py --lab): a separate blueprint and a separate database,
  localhost only, with flaws planted on purpose (section 5).
```

**Main design decisions:**

| Decision | Reason |
|---|---|
| **Server-side state** for sessions, timing and grading | The browser is an untrusted actor (TB1). It never decides the time, the score or the correct answer |
| One **`crypto.py`** module, with a *purpose* bound into every ciphertext and signature | A value encrypted for one purpose cannot be reused for another (for example, a question moved to another exam) |
| Keys in `instance/keys`, not in code or the database | A stolen database or a leaked repository does not reveal the keys |
| **CHECK constraints** in `02_Database/schema.sql` that repeat the app's rules | Defence in depth: a bug in one layer is caught by the next |
| No inline JavaScript or CSS, and no third-party requests | Makes a strict CSP possible (`script-src 'self'`) |

The full data-flow diagram with its trust boundaries is in the threat model (`03_Security/Threat-Model.pdf`).

## 3. Features

**Student dashboard:** exams open only at their start time, by the server's clock.

![Student dashboard](img/student-dashboard.png)

**Exam room:** autosave and the server's timer.

![Exam room](img/exam-room.png)

**Signed receipt.**

![Signed submission receipt](img/receipt.png)

**Instructor results:** every receipt is checked again against the database.

![Instructor results with the integrity check](img/instructor-results.png)

- **Exam room:** the timer counts down from the server's time. Each choice is saved to the server at once (an "Answer saved" mark). When the time ends, the saved answers are submitted automatically.
- **Watermark:** a faint watermark of the student's ID sits behind the questions, so a leaked screenshot shows who it came from.
- **Receipt:** a short code (`EXM-…`), the SHA-256 of the answers, and an HMAC signature.
- **Results page:** for every attempt the instructor sees "Matches" or "Changed", re-computed from what the database holds now.

## 4. Security by lecture

### Lecture 3: Input validation (Malak)

**Rule:** every value that comes from outside is checked against an **allow list** with a length limit, *before* it is used. Invalid input is rejected, not "cleaned".

- **One module:** `validation.py` holds every input rule: university ID, email (`@rst.edu.eg` only), name, exam title, dates, integers in a range, and search text. The full list of 41 input sources and their rules is in `03_Security/Input-Sources.pdf` (Milestone 3).
- **The server decides, not the browser.** The browser-side HTML attributes (`maxlength`, `pattern`) are a convenience only. The tests send raw requests that skip them (TL3_04, TL3_07, TL3_08).
- **Never trust hidden fields.** The role at sign-up is always `student`. Any `role` field the browser sends is ignored (TL3_05; the lab challenge *trust-the-browser* shows the opposite).

<!-- code: 01_Source_Code/examina/validation.py::int_in_range -->

### Lecture 4: Memory safety and integer overflow (Ahmed)

Python is memory-safe, but the **same class of bug** shows up at the edges, where Python hands numbers to C code (SQLite):

| Problem | Our protection | Test |
|---|---|---|
| URL id `99999999999999999999999` overflowed SQLite → **500** (found by our fuzzer: R2) | `BoundedIntConverter` caps URL integers at 2³¹−1; beyond that, 404 | TL4_03 |
| A form integer of 2⁶³, a negative duration, or a 1 MB title | `int_in_range` and `clean_text` reject it with a clear 400 | TL4_04 |
| A JSON body of any size | Size checked before parsing (1 KB; 413) | TL9_07 |

**The C exercise** (`01_Source_Code/c_memory_safety`) shows four classic memory bugs, each as a vulnerable version and a fixed version:

| Program | Vulnerable | Fixed |
|---|---|---|
| `01_receipt_label.c` | `strcpy`/`strcat` stack overflow | `strnlen` + `snprintf`, length checked |
| `02_answer_import.c` | `count * size` wraps a `uint32` (268,435,457 × 16 → 16 bytes) | strict parsing, `__builtin_mul_overflow`, `calloc`, a hard maximum |
| `03_question_lookup.c` | over-read that leaks the answer key ("Heartbleed" style) and a negative index | bounds checks on both ends |
| `04_session_logout.c` | use-after-free | `logout(&s)` wipes the memory and sets the pointer to `NULL` |

Each program is built four ways: vulnerable and fixed, each with AddressSanitizer and with hardening flags (`-fstack-protector-strong -D_FORTIFY_SOURCE=2 -fPIE -pie -Wl,-z,relro,-z,now`).
- `run_all.sh` runs **16 checks**, and all 16 pass.
- ASan catches every vulnerable version. Every fixed version runs clean.
- The over-read printed the real answer key `KEY: 2,1,3`. That is the proof the leak is real.
- Outputs: `03_Security/evidence/c_memory_safety/`.

### Lecture 5: Secure SDLC and security testing (Nourseen)

| SDLC phase | What we did | Where |
|---|---|---|
| Requirements | Security requirements SR1 to SR11, each with a test | Threat model, section 6 |
| Design | Threat model: 10 assets, 4 trust boundaries, 14 abuse cases, 20 STRIDE threats scored Likelihood × Impact | `03_Security/Threat-Model.pdf` |
| Implementation | One module per security concern, and a fix in its own commit for every finding | this report, section 4 |
| Testing | 86 security test cases, plus SAST (Bandit), SCA (pip-audit), DAST (OWASP ZAP), a fuzzer, and AddressSanitizer | Security Testing Report |
| Release | Every dependency pinned with a SHA-256 hash; scan before and after | `requirements.txt`, `03_Security/scans/` |

- **Measuring the tools honestly.** The Security Lab holds 11 planted flaws, and those are our ground truth. Bandit found 4 of 11 (36%).
- **The lesson:** logic flaws (trusting the browser, a missing lower bound) are found by tests, not by scanners.
- **Results:** total risk fell from **248 to 91 (−63%)**, and all 9 real findings were fixed (MTTR 3.9 h). All the metrics are in the Security Testing Report, section 7.

### Lecture 6: Authentication, sessions and cryptography (Nourseen)

| Mechanism | How | Test |
|---|---|---|
| Password policy | At least 12 characters (72 bytes at most: bcrypt's limit), a list of common passwords, and must not contain the name, email or ID | TL6_06 |
| Password storage | bcrypt, cost 12, its own salt per password | TL6_01, TL6_05 |
| No user enumeration | The same message for every failure, and a dummy bcrypt check for unknown users so the timing is the same | TL6_08 |
| Brute force | 5 failures lock the account for 15 minutes; 10 logins per minute per IP; every failure logged | TL6_07, TL6_09 |
| Session | 256-bit random token in a `__Host-` cookie (Secure, HttpOnly, SameSite=Lax). **Only its SHA-256 is stored**, so a stolen database cannot be used to sign in | TL6_12, TL6_13 |
| Fixation / expiry | A new token at every sign-in; idle expiry after 30 minutes; sign-out deletes the session on the server | TL6_14, TL6_15, TL6_16 |
| Two-step verification | TOTP for instructors and admins; the secret is encrypted with AES-GCM; a code can't be used twice (replay) | TL6_18, TL6_19, TL6_20 |
| Questions at rest | AES-256-GCM, bound to `question:<exam_id>`; the answer key is encrypted separately and never sent to the room | TL6_24, TL6_32, TL6_33, TL6_34 |
| Receipts | HMAC-SHA-256 over the answers' SHA-256, the score and the time; any later change shows as "Changed" | TL6_30, TL6_31 |
| Demo passwords | Not in the code: generated per install into `instance/demo-password.txt` (R1) | TL6_35 |

<!-- code: 01_Source_Code/examina/passwords.py::verify_password -->

<!-- code: 01_Source_Code/examina/crypto.py::encrypt -->

### Lecture 7: Secure file handling (Moaz)

The life of an uploaded PDF:
1. The user's file name is only a label. It never becomes a path.
2. The bytes stream into a private temporary file (`mkstemp`, mode 0600), with a size cap counted while reading.
3. **The same open file** is checked: the magic bytes `%PDF-`, an end marker, and no active content (`/JavaScript`, `/Launch`, embedded files). Checking the file we hold open closes the TOCTOU gap.
4. One atomic `os.replace` moves it to a random 32-hex name in `instance/uploads/`, outside the web folder.
5. Its SHA-256 is stored and checked again at every download.

**Download:**
- The resolved path must stay inside the upload folder (no `../`).
- The file is always sent as an attachment, with `nosniff` and a sandbox CSP.
- Only the owner, the exam's instructor, or a student of that exam can read it (TL7_08). All file rules: TL7_01 to TL7_13.

<!-- code: 01_Source_Code/examina/files.py::_check_pdf -->

### Lecture 8: Web security (Malak)

| Attack | Defence | Test |
|---|---|---|
| SQL injection | **Only parameterized queries** (`?` placeholders), never string building; Bandit finds none in the app | TL8_01, TL8_02 |
| XSS | Jinja auto-escaping, and a strict CSP: `script-src 'self'`, no inline code, `object-src 'none'`, `base-uri 'none'` | TL8_03, TL8_04, TL8_11 |
| CSRF | A token in every POST form and in the `X-CSRF-Token` header for `fetch`. It is an HMAC of a random seed (in a `__Host-` cookie) and the session, so it changes at sign-in | TL8_05 to TL8_09 |
| Clickjacking | `X-Frame-Options: DENY` and `frame-ancestors 'none'` | TL8_10 |
| Information leaks | `Server: eXamina` (no versions); error pages show only a reference number; `Referrer-Policy: no-referrer` | TL8_13, TL3_01, TL3_02 |
| IDOR | Every exam, attempt and file is loaded **with the owner in the SQL** (`WHERE id = ? AND student_id = ?`); anything else is 404 | TL6_22, TL6_23, TL7_08 |
| Transport | HTTPS only; HSTS on the real domain (not on localhost, where a self-signed certificate would lock the browser out) | TL8_10b |

The search box below shows `<script>alert(1)</script>` printed as **text**, not run:

![XSS payload shown as text](img/search-xss-escaped.png)

<!-- code: 01_Source_Code/examina/web_security.py::check_csrf -->

### Lecture 9: Malware and resource exhaustion (Ahmed)

| Threat | Defence | Test |
|---|---|---|
| Malicious upload (a PDF with JavaScript or `/Launch`) | Active-content check; stored outside the web folder; never executed; always downloaded as an attachment | TL9_05, TL7_11 |
| A file changed on disk after upload | SHA-256 recomputed on every download; a mismatch is refused and logged as critical | TL9_06 |
| Request flooding | Rate limits: login 10/min, sign-up 5/min, autosave 60/min | TL6_09, TL9_03 |
| Huge requests | 5 MB maximum body (413); 1 KB maximum JSON; a 100-question cap | TL9_01, TL9_07 |
| Supply chain (a substituted package) | Every dependency pinned with a SHA-256 hash; `pip install --require-hashes` refuses a changed file (R6, tested) | TL5_03 |
| Least privilege | Key files readable by their owner only (0600); the report query uses a read-only database connection | TL6_21, TL7_12 |
| Evidence that can't be quietly erased | The security log is append-only (the database refuses UPDATE and DELETE on it) | TL9_02 |

## 5. The Security Lab

`run.py --lab` adds six challenges. Each one has a **flaw planted on purpose**, marked `SEEDED-<id>` in the code.

| Challenge | Lecture | Flaw |
|---|---|---|
| The sign-up that trusts the browser | 3 | Role taken from a hidden field (CWE-602) |
| The bonus that wraps around | 4 | Integer wrap-around in the bonus (CWE-190) |
| The backup with weak password hashes | 6 | Unsalted MD5 and a hard-coded key (CWE-916) |
| The download that walks out of its folder | 7 | Path traversal (CWE-22) |
| The search that tells everything | 8 | SQL injection and XSS (CWE-89, CWE-79) |
| The formula runner | 9 | `eval` on user input (CWE-95) |

Why it exists:
1. It shows each lecture's attack working on a page that looks like ours, next to the real page where the attack fails.
2. It is the ground truth for the detection-rate metric (Lecture 5).

How it is kept apart:
- It runs on localhost only (any other address gets 404) and uses its own database.
- It is off unless `--lab` is given.
- Its flaws are counted apart from the real findings.

![The Security Lab](img/lab-index.png)

## 6. How to run and verify

```
python -m venv .venv
.venv\Scripts\pip install --require-hashes -r 01_Source_Code\requirements-dev.txt
cd 01_Source_Code
..\.venv\Scripts\python.exe run.py --lab
```

Open `https://localhost:8443`. The certificate is self-signed, so the browser warns once (Advanced → Proceed). The demo password is generated into `01_Source_Code\instance\demo-password.txt`.

| Account | Role | Note |
|---|---|---|
| `sara.ahmed@rst.edu.eg` | Student | Password only |
| `laila.mansour@rst.edu.eg` | Instructor | Sets up two-step verification at first sign-in |
| `hany.fouad@rst.edu.eg` | Instructor | |
| `omar.khaled@rst.edu.eg` | Administrator | Two-step verification |

To run the test suite: `..\.venv\Scripts\python.exe -m pytest -q` (177 runs).

## 7. Related documents

| Document | What it holds |
|---|---|
| `04_Documents/Security-Testing-Report.pdf` | Test cases, findings with CVSS, scans before and after, metrics |
| `03_Security/Threat-Model.pdf` | Assets, trust boundaries, abuse cases, STRIDE with risk before and after |
| `03_Security/Input-Sources.pdf` | Every input source and its validation rule (Milestone 3) |
| `03_Security/findings.csv` | Every finding with detection and fix times |
| `01_Source_Code/c_memory_safety/README.md` | The C exercise and Milestone 4 analysis |
