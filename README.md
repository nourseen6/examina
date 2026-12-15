<p align="center">
  <img src="05_Web_Design/brand/examina-wordmark.svg" alt="eXamina" width="260">
</p>

<p align="center"><b>Exams you can trust.</b><br>
Secure online examinations for universities: sealed papers, fair timing, provable submissions, tamper-evident grades.</p>

<p align="center">
  <img alt="status" src="https://img.shields.io/badge/status-in%20development-1E56C8">
  <img alt="python" src="https://img.shields.io/badge/python-3.12%2B-0B1F3A">
  <img alt="license" src="https://img.shields.io/badge/license-private-555">
</p>

---

## What is eXamina?

eXamina is a web platform for running university exams online, built so that **students, instructors and administrators can trust the result**.

Most exam tools stop at "the student answered and got a mark". eXamina also answers the questions that come after:

- *Was the paper seen before the exam started?* Papers stay **sealed** (encrypted) until the scheduled start time.
- *Did the student really submit on time?* Every submission comes with a **signed receipt** that anyone can verify.
- *Has anyone changed a grade since it was published?* Every grade change goes into a **tamper-evident ledger**.
- *Did anyone try to cheat?* An **integrity report** shows what happened during each attempt.

> The **X** in the logo is a check mark and a cross at once: right and wrong, graded fairly.

---

## Features

### For students
- **Exam lobby** with upcoming exams, rules and a countdown
- **Distraction-free exam room**: large timer, question navigator, autosave on every answer
- **Answer-file upload** (PDF, PNG, JPG) for written or handwritten questions
- **Signed submission receipt** with time and fingerprint, downloadable and verifiable
- **Results page** with per-question feedback once grades are published

### For instructors
- **Exam builder**: multiple-choice and file-answer questions, question banks, points and time windows
- **Per-student randomization** of question selection, question order and option order
- **Hall mode**: require an access code announced in the room, or limit access to the lab network
- **Grading workspace** for file answers, with inline scores and comments
- **Integrity report** per student: tab switches, copy attempts, fullscreen exits and second-device logins, all timestamped
- **Search** across exams, students and submissions

### For administrators
- **Users and roles** (student, instructor, admin) with role-based access everywhere
- **Security event log**: logins, lockouts, denied requests, file rejections, ledger checks
- **Security Evidence Center**: run the built-in attack test suite against the live platform and see the results and security metrics in one place

---

## Trust by design

| Promise | How eXamina keeps it |
|---|---|
| Only the right person signs in | Strong password policy, bcrypt hashing, **TOTP two-factor** for instructors and admins, rate-limited login with lockout |
| Papers can't leak before the exam | Questions stored **AES-GCM encrypted** and released only inside the exam window; correct answers never reach the browser |
| Time is fair for everyone | The **server's clock** decides; answers outside the window are rejected whatever the browser says |
| Submissions can be proven | **Digitally signed receipts** binding the submission, its SHA-256 fingerprint and the server time |
| Grades can't be quietly changed | **Hash-chained, HMAC-signed grade ledger**; one click verifies the whole chain and shows who changed what, and when |
| Uploaded files are safe | Type checks on the real file content (magic bytes), size and dimension limits, random storage names, storage outside the web root, never executed, integrity hash checked on every download |
| The web layer is hardened | Parameterized queries only, context-aware output encoding, strict Content Security Policy, CSRF tokens, HSTS and anti-framing headers, schema-validated APIs |
| The platform stays up at 9:00 sharp | Request size limits, rate limits, timeouts, pagination caps and bounded resource use |
| The software itself is trustworthy | Hash-pinned dependencies, automated SAST, SCA, DAST and secret scanning, and the app runs as a normal user with least privilege |

---

## Exam integrity: what we promise, and what we don't

No software can see a phone under a desk, and eXamina doesn't pretend to. What it does:

- **Blocks** every cheating path the platform controls: shared answer keys, early access, extra time, second devices, remote access during hall exams.
- **Detects and timestamps** what it can't block: tab switches, copy/paste, leaving fullscreen.
- **Traces leaks**: a faint per-student watermark on every question shows who a leaked screenshot came from.

Integrity events are **evidence for the instructor, not automatic punishment**.

---

## Quick start

Requires Python 3.12 or newer. Runs on your own machine only (`127.0.0.1`).

```powershell
git clone https://github.com/nourseen6/examina.git
cd examina
py -m venv .venv
.\.venv\Scripts\python.exe -m pip install --require-hashes -r 01_Source_Code\requirements-dev.txt
cd 01_Source_Code
..\.venv\Scripts\python.exe run.py
```

Every package is pinned to an exact version and SHA-256 hash, so a changed or substituted package is refused (`requirements.txt` to run the app, `requirements-dev.txt` adds the test and scan tools).

Then open `https://localhost:8443`. The first run creates the database with fictional demo data, a secret key, the encryption keys and a local HTTPS certificate in `01_Source_Code/instance/` (never committed). Your browser warns about the self-signed certificate; that is expected on localhost.

The demo accounts (`sara.ahmed@rst.edu.eg`, `laila.mansour@rst.edu.eg`, `omar.khaled@rst.edu.eg`) share one password, generated on the first run into `01_Source_Code/instance/demo-password.txt`. To choose it yourself, set `EXAMINA_DEMO_PASSWORD` before the first run.

Run the tests:

```powershell
cd 01_Source_Code
..\.venv\Scripts\python.exe -m pytest -q
```

---

## Project layout

| Folder | What is inside |
|---|---|
| `01_Source_Code/` | The Flask application (`examina/`), tests, `run.py`, `requirements.txt` |
| `02_Database/` | `schema.sql`: every table and its safety rules |
| `03_Security/` | Security plan, threat model, scan results before and after fixes, test evidence |
| `04_Documents/` | All documents as PDF. Editable sources are in `04_Documents/_source/` |
| `05_Web_Design/` | Clickable UI prototype and brand assets |

---

## Built with

Python · Flask · Jinja2 · SQLite · bcrypt · cryptography · pytest · Bandit · pip-audit · OWASP ZAP

## Documentation

- [Security plan and build steps (PDF)](03_Security/Security-Plan.pdf)
- [Product requirements, draft v0.1 (PDF)](04_Documents/03-Product-Requirements-Draft.pdf)
- [Project map: how every part works (PDF)](04_Documents/05-Project-Map.pdf)
- [UI prototype](05_Web_Design/prototype/) · [Design direction (PDF)](04_Documents/04-Design-Direction.pdf)
- [Project proposal (PDF)](04_Documents/02-Project-Proposal.pdf)
- [Course requirements analysis (PDF)](04_Documents/01-Course-Requirements-Analysis.pdf)

---

<p align="center">
  <img src="05_Web_Design/brand/rst-university-logo.jpg" alt="Alryada University for Science and Technology" width="56"><br>
  <sub>Built by students of Alryada University for Science and Technology (RST) for CSS404 Secure Programming.<br>
  Not an official university system. All demo data and accounts are fictional.</sub>
</p>
