# eXamina: Project Scope and Build Plan

> CSS404 Secure Programming, final project. Read this before writing any code.
> Rule: we finish everything in **In scope** first, in order. Then we add **Extras**, one at a time, only while time is left.

---

## 1. What the doctor grades

| # | Criterion | Weight |
|---|---|---|
| 1 | Lecture 3: Input validation and defensive programming | 10% |
| 2 | Lecture 4: Buffer overflow and memory safety | 10% |
| 3 | Lecture 5: Secure SDLC and security testing | 10% |
| 4 | Lecture 6: Secure authentication and cryptography | 10% |
| 5 | Lecture 7: Secure file handling and OS security | 10% |
| 6 | Lecture 8: Web security and injection prevention | 10% |
| 7 | Lecture 9: Malware prevention and resource handling | 10% |
| 8 | Application functionality and integration | 10% |
| 9 | Technical documentation | 10% |
| 10 | Presentation, live demo and individual discussion | 10% |

**70% of the grade is the seven lectures.** The design is not graded. The assignment says it directly: the goal is secure programming "rather than simply developing a functional or visually attractive web application". The UI prototype is already done, so we spend no more time on design.

### Rules written in the assignment (we follow them literally)

- Every concept in Lectures 3 to 9 must be **implemented and demonstrated**. Theory alone does not get full marks.
- "Screenshots alone are not sufficient evidence." Every claim needs code, a test, and test output or logs.
- "Students must be able to explain and demonstrate their submitted source code." The doctor **can** ask about code.
- Each student is questioned individually. Grades inside one group can differ.
- All group members must attend the presentation.
- The group must choose a **project leader**. Only the leader submits on the LMS.
- Only fictional data. Testing only on our own app on localhost.
- External libraries are allowed if we understand and document them.

### Traps most groups will miss

1. **Lecture 4 in Python.** Python is memory-safe, so the assignment requires a **supplementary C/C++ memory-safety exercise** as well as memory controls inside the app. Forgetting it can cost the whole 10%.
2. **Three tests for every lecture.** That means 21 or more tests, and each lecture needs its own 3. Ten tests on Lecture 8 do not cover Lecture 4.
3. **HTTPS and MFA are written as requirements** in Lecture 6. Both must really work, not only be described.
4. **"Prevent OS command injection"** is required even if the app does not need a shell. We show the safe pattern in one real place.
5. **"Demonstrate continuous security improvement"** (Lecture 5). We must show a scan, a fix, and a re-scan with numbers before and after.
6. The **Technical Report** and the **Security Testing Report** are two separate PDFs.
7. The ZIP needs exact names: `CSS404_Group_XX_Project.zip` with folders `01` to `07` and a `README.txt` with fictional demo accounts.

---

## 2. Lecture by lecture: what is required and what we build

Lectures 1 and 2 are not graded on their own. They feed Lecture 5: the threat model (STRIDE, assets, trust boundaries, least privilege, defense in depth) is required in Task 3 and in the report.

Each lecture below has four parts:
- **Doctor asks**: the assignment task, word for word in short form, plus the "Course Project Milestone" from the end of the lecture.
- **We build**: where it lives in eXamina.
- **Tests**: at least 3, written so we can run them and save the output.
- **Demo**: what we show live in the discussion.

### Lecture 3: Input validation and defensive programming

**Key areas in the lecture:**
- Untrusted input sources.
- Allow lists vs deny lists ("define what good data looks like and reject everything else").
- Type, format, length and range checks.
- Secure error messages.
- SQL, command and XSS injection.
- Defensive programming: assume failure.

**Doctor asks:**
- Client-side and server-side validation.
- Allow lists.
- Checks on type, format, length and numeric range.
- Reject malformed input.
- Secure exception handling.
- Prevent injection.
- Defensive programming.

**Milestone #3:** document every input source, the allow-list rule for each input, the attacks each rule prevents, and tests that show malformed data is rejected.

**We build:**
- One validation module used by every form and API:
  - University ID: `^\d{8}$`.
  - Email: `^[a-z0-9._-]{2,40}@rst\.edu\.eg$`.
  - Name: letters and spaces only, 2 to 60 characters.
  - Exam title: allow list, 3 to 80 characters.
  - Duration: 5 to 180 minutes.
  - Marks: 0 to 100.
  - MCQ answer: 1 to 4.
- The same rules in HTML (`pattern`, `maxlength`, `min`, `max`) for the client side. The server never trusts them.
- Global error handlers (400, 403, 404, 413, 429, 500) that show a safe message and a reference ID. The full error goes only to the server log.
- An **Input sources table** in the report: every form field, URL parameter, JSON field and uploaded file.

**Tests:**
- T3-1: Sign up with ID `2023abcd`. Expected: rejected.
- T3-2: Duration `-5` and `99999`. Expected: rejected.
- T3-3: Forced server error. Expected: no stack trace on the page.
- T3-4: Name `<script>`. Expected: rejected by the allow list.

**Demo:** turn off the browser checks with dev tools, send bad data, and the server still rejects it.

### Lecture 4: Buffer overflow and memory safety

**Key areas in the lecture:**
- Stack, heap, data and code segments.
- Buffer overflow and integer overflow (wraparound).
- Use-after-free and memory disclosure (Heartbleed).
- Bounded functions (`fgets`, `snprintf`).
- ASLR, stack canaries, ASan.
- The lab used `gcc -fstack-protector-strong -D_FORTIFY_SOURCE=2` and AddressSanitizer on 5 exercises.

**Doctor asks:**
- Input length and buffer size limits.
- Array and index boundary checks.
- Prevent integer overflow.
- Secure memory allocation and resource management.
- Prevent memory leaks and memory disclosure.
- Memory safety and boundary testing.
- **Plus a C/C++ exercise**, because we use Python.

**Milestone #4:** analyze a vulnerable C program, find the unsafe operations, explain the exploit, and fix it with bounded APIs and safe integer math.

**We build, inside the app:**
- A maximum length on every field. A global request size limit (`MAX_CONTENT_LENGTH`).
- Question index boundary checks: `0 <= q < number_of_questions`. Without them, a student could ask for question 999 or -1.
- Range checks that stop integer overflow at storage limits. Examples: total marks, duration, and the 64-bit SQLite integer.
- Files read in fixed-size chunks, never loaded whole into memory.
- Every file and database connection closed with `with` or teardown.
- No debug mode and no memory or stack details in responses.

**We build, as the C exercise** (folder `01_Source_Code/c_memory_safety/`):
- Three small programs, each with a vulnerable version and a fixed version:
  1. Stack overflow: `strcpy`, fixed with a bounded copy and a length check.
  2. Integer wraparound before `malloc`, fixed with `__builtin_mul_overflow` and a size limit.
  3. Out-of-bounds read, fixed with a bounds check.
- A `Makefile` that builds with ASan and the hardening flags.
- The ASan output of the vulnerable versions and the clean output of the fixed versions, saved as evidence.

**Tests:**
- T4-1: Request question index `-1` and `9999`. Expected: rejected, no crash.
- T4-2: 1 MB value in a text field. Expected: rejected.
- T4-3: Marks `9223372036854775808`. Expected: rejected.
- T4-4 to T4-6: ASan reports on the vulnerable C programs, and clean runs of the fixed ones.

**Demo:** run the vulnerable C program and show the ASan error, then run the fixed one.

### Lecture 5: Secure SDLC and security testing

**Key areas in the lecture:**
- Security in every SDLC phase.
- Shift-left cost.
- SAST, DAST, SCA and penetration testing.
- Fuzzing.
- Vulnerability management: Discover, Analyze, Remediate, Verify, Monitor.
- DevSecOps.
- **Metrics** (these were on the midterm):
  - SAST detection rate.
  - Combined SAST + DAST coverage.
  - False positive rate, `FPR = FP / (FP + TN)`.
  - MTTR.
  - Defect density per KLOC.
  - Attack surface reduction.
  - Risk = likelihood × impact.

**Doctor asks:**
- Security requirements.
- Secure SDLC.
- Assets, threats, vulnerabilities and trust boundaries.
- STRIDE threat model.
- SAST, DAST and SCA.
- Document and fix vulnerabilities.
- Show continuous improvement.

**Milestone #5:** security requirements baseline, updated threat model, evidence of SAST and DAST runs, and a formal vulnerability assessment report.

**We build:**
- Security requirements SR-01 to SR-xx. We already have a draft in the requirements PDF.
- An asset list.
- A trust boundary diagram: browser → Flask → SQLite, and the file store.
- A STRIDE table with likelihood × impact scores.
- **SAST**: Bandit, with Semgrep if time allows.
- **SCA**: pip-audit, plus `pip check`.
- **DAST**: OWASP ZAP baseline scan against localhost, or our scripted attack suite if ZAP cannot be installed.
- **Improvement cycle**:
  1. Run the scans on the first version (v0) and record the real findings.
  2. Fix them.
  3. Re-run the scans.
  4. Report the metrics before and after: findings count, FPR, defect density per KLOC, and MTTR.
- **Known ground truth from the Security Lab** (see section 3): the lab holds seeded vulnerabilities that we know in advance. Running Bandit and ZAP on it gives a real SAST detection rate, a real combined SAST + DAST coverage and a list of what each tool missed. Seeded findings and real findings are always reported separately.
- A DevSecOps pipeline **plan**: the gates on each pull request. The L5 lab says a hypothetical pipeline is acceptable.

**Tests:**
- T5-1: Bandit report on v0, then on the final version.
- T5-2: pip-audit with zero known vulnerable dependencies.
- T5-3: DAST run with findings listed and fixed or explained.
- T5-4: A fuzz test of the sign-up and answer endpoints with 200 random inputs. Expected: no 500 errors.

**Demo:** open the vulnerability tickets: found, fixed, retested.

### Lecture 6: Secure authentication and cryptography

**Key areas in the lecture:**
- Authentication vs authorization.
- MFA.
- bcrypt or PBKDF2 with a unique salt.
- Rainbow tables and credential stuffing.
- Session hijacking and fixation: random tokens, HttpOnly, regenerate on login.
- Symmetric vs asymmetric encryption, hashes, HMAC, digital signatures.
- Key management.
- The L6 lab used `secrets`, `hashlib.pbkdf2_hmac` and `hmac.compare_digest`.

**Doctor asks:**
- Secure registration and login.
- Password policy.
- Hashing and salting.
- **MFA**.
- RBAC.
- Secure sessions, with expiry and secure logout.
- Rate limiting against brute force.
- Encryption of selected sensitive data.
- Key management.
- **HTTPS** and secure cookies.

**Milestone #6:** bcrypt or PBKDF2, secure session tokens with HttpOnly, and HTTPS for all sensitive traffic.

**We build:**
- **Sign-up**: students only, with the ID and university email allow lists.
- **Password policy**: 12 or more characters, checked against a list of common passwords.
- **Passwords**: bcrypt, which includes the salt.
- **Login**:
  - Generic error message, so attackers can't tell which accounts exist.
  - Rate limit of 5 per minute per IP.
  - Account lockout for 15 minutes after 5 failures.
  - Every attempt logged.
- **MFA**: TOTP codes (pyotp), mandatory for instructors and admins.
- **RBAC**: a `@role_required("instructor")` check on every route and API, enforced on the server.
- **Sessions**:
  - New session on login, which prevents fixation.
  - 30 minutes idle timeout.
  - Logout clears the session on the server.
  - Cookies set to `Secure`, `HttpOnly` and `SameSite=Lax`.
- **HTTPS**: a local self-signed certificate, plus HSTS.
- **Encryption**: exam questions and answer keys encrypted with AES (Fernet) and decrypted only after the start time.
- **Key management**:
  - Keys live in an environment file outside the repo, never in code.
  - A rotation procedure is documented.
  - `.gitignore` blocks key files, and gitleaks checks the repo.

**Tests:**
- T6-1: Stored passwords are bcrypt hashes. Two users with the same password get different hashes.
- T6-2: Sixth wrong password inside a minute. Expected: blocked (429), then the account locks.
- T6-3: Student opens an instructor URL. Expected: 403.
- T6-4: Session ID changes after login. The cookie has `Secure` and `HttpOnly`.
- T6-5: Staff login without a TOTP code. Expected: refused.
- T6-6: The questions column in the database is unreadable ciphertext.

**Demo:** log in as an instructor with the authenticator code, then open the database and show the encrypted questions.

### Lecture 7: Secure file handling and OS security

**Key areas in the lecture:**
- File permissions (chmod, ACLs).
- Least privilege.
- Process isolation.
- Path traversal: canonicalize with `realpath`.
- Unsafe uploads that lead to remote code execution.
- TOCTOU race conditions: atomic operations such as `mkstemp` and `O_EXCL`.
- Temporary files.

**Doctor asks:**
- Secure upload and download.
- Validate extension, content type and size.
- Safe file names and storage.
- Prevent path traversal.
- File access permissions.
- Least privilege.
- Secure temporary files.
- Prevent TOCTOU.
- Prevent unauthorized file access and execution.

**Milestone #7:** secure uploads (validation, renaming, safe storage), canonicalized and boundary-checked paths, and the lowest possible OS privileges.

**We build:**
- **Instructors** upload an exam attachment (PDF). **Students** upload an answer sheet (PDF) for written questions.
- **Upload checks**:
  - Extension is `.pdf`.
  - The content starts with `%PDF-`, checked against the magic bytes, not the browser's claimed type.
  - Size is 5 MB or less.
- **File names**: a random name (`uuid4`). The original name is kept only in the database, after it passes the allow list.
- **Storage**:
  - Files go in `instance/uploads/`, outside the web root and never served as static files.
  - Permission `0o600`.
- **Temp files and TOCTOU**:
  1. Write the upload to a secure temporary file (`tempfile.mkstemp`).
  2. Validate it.
  3. Move it into place with atomic `os.replace`.
  4. Check and use the same open file, so there is no gap between the check and the use.
- **Download**:
  - Check the user's permission first.
  - Resolve the path with `realpath` and confirm it is inside the upload folder.
  - Send it as an attachment with `X-Content-Type-Options: nosniff`.
- **Least privilege**:
  - The app runs as a normal user.
  - Reports open the database read-only (`mode=ro`).
  - Documented in the report.

**Tests:**
- T7-1: Upload `shell.php` renamed to `exam.pdf`. Expected: rejected by the magic-bytes check.
- T7-2: Download `../../app.py`. Expected: rejected.
- T7-3: Upload a 6 MB file. Expected: 413.
- T7-4: Student downloads another student's answer sheet. Expected: 403.

**Demo:** rename a script to `.pdf` and upload it. eXamina refuses it and logs the attempt.

### Lecture 8: Web security and injection prevention

**Key areas in the lecture:**
- Web attack surfaces.
- SQL injection: parameterized queries.
- OS command injection: avoid the shell, use argument lists.
- XSS: context-aware encoding and CSP.
- CSRF: anti-CSRF tokens and SameSite cookies.
- Session cookies.
- Secure API design with validation and rate limiting.

**Doctor asks:**
- Parameterized queries.
- Prevent OS command injection.
- Prevent XSS and CSRF.
- Context-aware output encoding.
- HTTP security headers.
- CSP.
- API authentication and authorization.
- API rate limiting.
- Protect endpoints.

**Milestone #8:**
- No string concatenation in SQL.
- A strict CSP.
- Anti-CSRF tokens on every POST.
- HSTS and X-Frame-Options.

**We build:**
- **SQL**: `?` parameters on every query, in one data layer. A grep check in CI confirms no f-string SQL.
- **XSS**:
  - Jinja2 auto-escaping on, and no `|safe` on user data.
  - JSON responses through `jsonify`.
  - Search terms are encoded when shown.
- **CSRF**: Flask-WTF tokens on every form. The `X-CSRFToken` header on API POSTs.
- **CSP**: `default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'none'`. The prototype already has no inline scripts, so this works.
- **Headers**: HSTS, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `Permissions-Policy`.
- **Command injection**: the app never calls a shell. In the one place it starts a process (the admin "Check dependencies" button, which also covers Lecture 9), it uses `subprocess.run([...], shell=False, timeout=...)` with a fixed argument list. Bandit confirms there are no shell calls.
- **API**:
  - `/api/answers` (autosave), `/api/timer` and `/api/search`.
  - Each needs a session, the right role and a CSRF token.
  - Each is rate-limited.

**Tests:**
- T8-1: Search for `' OR '1'='1`. Expected: treated as text, no extra rows.
- T8-2: Exam title `<script>alert(1)</script>`. Expected: shown as text and blocked by CSP.
- T8-3: POST without a CSRF token. Expected: 400.
- T8-4: Security headers present on every response.
- T8-5: API called without a session. Expected: 401. More than 60 calls a minute. Expected: 429.

**Demo:** run the SQL injection and XSS payloads live in the search box.

### Lecture 9: Malware prevention and secure resource handling

**Key areas in the lecture:**
- Malware types and lifecycle.
- Unauthorized execution.
- Safe parsing of untrusted data.
- Resource exhaustion and DoS: size limits, quotas and timeouts.
- Streaming reads with a limit.
- Sandboxing.
- Supply chain: SCA and dependency monitoring.
- Code signing and integrity checks with hashes and signatures.

**Doctor asks:**
- Prevent unauthorized code execution.
- Safe parsing of untrusted data.
- Never execute uploaded files.
- Secure allocation and release of resources.
- Correct handling of files and database connections.
- Resource consumption limits.
- Prevent DoS.
- Request size limits and execution timeouts.
- Dependency verification.
- File or software integrity verification.

**Milestone:** this lecture has no milestone slide. We follow its summary table.

**We build:**
- **No execution**:
  - Uploads are never executed, imported or served inline.
  - No `eval` or `pickle` on user data.
- **Safe parsing**:
  - JSON size is limited and the schema is checked.
  - PDFs that contain `/JavaScript` or `/Launch` are rejected as active content.
- **Limits**:
  - `MAX_CONTENT_LENGTH` of 5 MB.
  - Rate limits.
  - Search results capped at 50 per page.
  - SQLite busy timeout.
  - Timeouts on every subprocess.
  - Streaming file reads in chunks.
- **Resources**: database connections closed on teardown, and files opened with `with`.
- **Dependency verification**:
  - Pinned `requirements.txt` with hashes (`pip install --require-hashes`).
  - pip-audit.
  - `pip check` from the admin page.
- **Integrity verification**:
  - Each upload gets a SHA-256 hash when saved, checked again before download. A changed file is refused.
  - Each exam submission gets an HMAC-signed receipt.

**Tests:**
- T9-1: Upload a PDF that contains `/JavaScript`. Expected: rejected.
- T9-2: Change a stored file on disk, then download it. Expected: integrity failure, download refused, event logged.
- T9-3: 20 MB request body. Expected: 413 without reading it all.
- T9-4: `pip install --require-hashes` with one hash changed. Expected: install fails.

**Demo:** edit an uploaded file on disk, then try to download it. eXamina refuses it.

### Functionality and integration (10%)

The 13 minimum requirements, each one shown in the demo:

| Requirement | In eXamina |
|---|---|
| Browser UI | Pages from the prototype, turned into Jinja templates |
| Frontend and backend integration | Flask routes and JSON APIs |
| Database | SQLite (`02_Database/schema.sql` and `seed.sql`) |
| Registration and login | Student sign-up, login for everyone |
| User and admin dashboards | Student, instructor and admin dashboards |
| RBAC | Student, instructor, admin |
| CRUD | Instructor creates, views, edits and deletes exams and questions. Admin manages users. |
| Search | Exams and students |
| Secure file upload and download | Exam attachment and answer sheet PDFs |
| Sensitive data protection | bcrypt, encrypted questions, HTTPS |
| Secure API endpoints | Autosave, timer, search |
| Security event logging | Security log table and admin log view |
| Error and exception handling | Safe error pages and logged reference IDs |

**The exam flow, end to end:**
1. The instructor creates an MCQ exam with a time window.
2. The student sees it on the dashboard and starts it when the window opens.
3. The server keeps the clock. Answers autosave.
4. The student submits and gets a receipt.
5. Grading is automatic.
6. The instructor publishes the results.
7. The admin sees the log.

### Documentation (10%) and presentation (10%)

- **Technical Report PDF**: the 19 sections the assignment lists, in that order. Each lecture section has an explanation, code, a screenshot and test evidence.
- **Security Testing Report PDF**: all tests in the required format:
  - ID
  - lecture
  - mechanism
  - description and input
  - expected result
  - actual result
  - Pass/Fail
  - evidence
  - corrective action
  
  Plus the tool outputs, findings and fixes.
- **Presentation (PPTX)**: idea, architecture, functions, security per lecture (vulnerable code next to secure code), test results, fixes, contributions, conclusion.
- **Project Map**: one card per feature, with what it does, why, how the data flows and how to demo it. The team studies this for the discussion. Each member owns two lectures.

---

## 3. In scope: build steps, in order

Estimates assume Nourseen and Claude build together. Team members join when they are free.

| Step | What | Covers | Estimate |
|---|---|---|---|
| **1** | **Base app**: Flask app, SQLite schema and fictional seed data, templates from the prototype, error handlers, security log, HTTPS with a local certificate | Function, L3, L9 | 2 h |
| **2** | **Accounts**: sign-up with allow lists, bcrypt, password policy, login with rate limit and lockout, sessions, logout, RBAC, TOTP for staff | L6, L3 | 2.5 h |
| **3** | **Exam features**: instructor CRUD for exams and questions, search, student dashboard, exam room with server timer and autosave API, submission, automatic grading, results, admin users page and log view | Function, L8 API, L4 bounds | 3.5 h |
| **Lab** | **eXamina Security Lab** (first version): 6 capture-the-flag challenges with seeded vulnerabilities, flags, a "What happened?" page per challenge, solved challenges saved per user. Details below. | L5 metrics, demo for every lecture | 2 h |
| **4** | **Files**: upload and download with checks, temp file then atomic move, path checks, permissions, integrity hash | L7, L9 | 1.5 h |
| **5** | **Hardening**: CSRF, CSP and headers, API rate limits, request limits, encryption of questions, safe JSON and PDF parsing, the dependency check button | L8, L9, L6 | 1.5 h |
| **6** | **Memory safety**: limits inside the app, plus the C exercise with ASan evidence | L4 | 1.5 h |
| **7** | **SDLC**: security requirements, STRIDE and risk table, trust boundary diagram, Bandit, pip-audit and DAST on v0, fixes, re-scan, metrics | L5 | 2 h |
| **8** | **Tests**: 21 or more pytest tests (aiming for 4 per lecture) that save their own evidence into `07_Security_Testing_Evidence` | All | 2 h |
| **9** | **Reports**: Technical Report PDF and Security Testing Report PDF | Docs | 3 h |
| **10** | **Hand-in**: presentation, contributions PDF, `README.txt` with demo accounts, ZIP with the exact names, final checklist, team study session | Presentation | 1.5 h |

**Total: about 23 hours.** That is tight for two days, so Extras start only after Step 8 passes. If time runs short, the Lab shrinks before any graded step does.

### eXamina Security Lab

A training range inside eXamina, built like the capture-the-flag (CTF) platforms security people practise on. It is **intentionally vulnerable and says so**: that is what makes it safe, honest and usable for teaching. The doctor can reuse it in future runs of CSS404.

**What a student sees:**
1. **A list of challenges.** Each has a name, a difficulty and the lecture it belongs to. Example: "The search that tells everything", easy, Lecture 8. Goal: make the search show students it should hide.
2. **A flag.** When the attack works, the page reveals a secret code such as `EXAMINA{...}`. The student submits it, and the challenge counts as solved. This proves the attack really worked.
3. **A "What happened?" page**, unlocked after solving:
   - The vulnerable code next to the secure code, the way the doctor teaches.
   - The root cause: why the flaw existed.
   - How the real eXamina blocks the same attack.
   - The CWE number.
4. **Progress.** Students log in with their eXamina account and see which challenges they solved.

**The six challenges (first version):**

| Lecture | Seeded vulnerability | Expected to be found by |
|---|---|---|
| 3 | Sign-up that validates only in the browser | Manual attack |
| 4 | The vulnerable C programs from Step 6 | ASan |
| 6 | Passwords stored as unsalted MD5, and a secret key written in the code | Bandit |
| 7 | File download that accepts `../../` | ZAP or manual attack |
| 8 | Search with SQL injection and XSS | Bandit and ZAP |
| 9 | Import that uses `pickle` or `eval` | Bandit |

**Safety rules:**
- Off by default. It runs only with `run.py --lab`, on 127.0.0.1. A normal run returns 404 for `/lab`, and a test checks that.
- A red banner on every lab page: "Intentionally vulnerable, for training only."
- Its own database with fictional data, so an attack can never touch the real one.
- Its own folder, `01_Source_Code/examina/lab/`. Every seeded flaw has a comment with its ID and CWE.
- Reports always separate **seeded** findings from **real** ones.

**Built to be extended:** one challenge is one file (its routes, flag, and "What happened?" text). Adding a challenge does not touch the rest of the app.

**Who uses it:**
- **Team members** attack the challenges for their lectures from the browser, without reading the code, and write each one up in pentest format.
- **The scanners** (Lecture 5) run on it, which gives the detection metrics.
- **In the discussion**, the same attack is shown twice: it works on the lab version and is blocked by the real eXamina.

**Later (future improvements):** an instructor view of class progress, and switches to open or close each challenge.

---

## 4. Extras (out of scope until Step 8 is done)

Ordered by impact in the discussion per hour of work.

| # | Extra | Why the doctor will notice | Estimate |
|---|---|---|---|
| E1 | **"Break it yourself" grade ledger.** Each grade is chained to the previous one with an HMAC. In the demo the doctor edits a grade directly in the database, and the admin page turns red: "Record broken at entry 7". | Shows integrity, hashing and non-repudiation in 10 seconds. Nobody else will do it. | 1 h |
| E2 | **"Run all attacks" button** on the admin page. It runs the attack suite against the app and shows each attack as Blocked, with evidence. It can also run the same attacks on the Security Lab to show them succeeding there. | The doctor sees every lecture working in 30 seconds. It reuses the Step 8 tests. | 2 h |
| E3 | **Public receipt check.** Anyone enters a receipt code and sees whether it is genuine and when it was submitted. | Real use for students, and it explains signatures simply. | 1 h |
| E4 | **Light anti-cheating**: per-student question order, one active session per attempt, and logging of tab switches and copy attempts in the integrity report. | Fits the exam idea and the doctor's interest in logging. | 1.5 h |
| E5 | **Vulnerable vs secure code** on one slide for each lecture. | The doctor teaches this way. It costs no code time. | 0.5 h |

### Cut on purpose (we do not build these)

PostgreSQL and Docker, a real CI server, Ed25519 signatures (HMAC is enough), essay grading, hall codes and IP allow lists, per-student watermarks, and the full exam builder with question banks. We can list them in the report under "Future improvements".

---

## 5. Stack

| Need | Choice | Why |
|---|---|---|
| Language and framework | Python 3.12, Flask, Jinja2 | What the doctor teaches with, and what the team knows |
| Database | SQLite (`sqlite3`, `?` parameters) | The doctor's own lab setup, no install |
| Passwords and MFA | bcrypt, pyotp | Lecture 6 |
| Encryption | `cryptography` (Fernet, AES) | Standard library, as the lecture asks |
| CSRF | Flask-WTF | Lecture 8 |
| Rate limiting | Flask-Limiter | Lectures 6 and 8 |
| Headers and CSP | Our own `after_request` hook | Simple and easy to explain |
| Tests | pytest | Saves evidence automatically |
| SAST, SCA and DAST | Bandit, pip-audit, OWASP ZAP or a scripted attack suite | Lecture 5 |
| C exercise | GCC with ASan (WSL or Linux) | Lecture 4 lab |

---

## 6. Definition of done (hand-in checklist)

- [ ] App runs from `README.txt` steps on a clean machine.
- [ ] All 13 minimum requirements shown in the demo.
- [ ] Every item in Lectures 3 to 9 above built and linked to a test.
- [ ] 21 or more tests, at least 3 per lecture, with saved evidence beyond screenshots.
- [ ] Scan before and after, with metrics.
- [ ] C exercise with ASan output.
- [ ] Technical Report PDF with all 19 sections.
- [ ] Security Testing Report PDF.
- [ ] Presentation PPTX.
- [ ] Contributions PDF, honest and per person.
- [ ] `README.txt` with fictional demo accounts.
- [ ] ZIP named `CSS404_Group_XX_Project.zip` with `01` to `07` and `README.txt`.
- [ ] Leader chosen, and every member able to explain their two lectures from the Project Map.
