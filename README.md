<p align="center">
  <img src="assets/brand/rst-university-logo.jpg" alt="Alryada University for Science and Technology logo" width="110">
</p>

<h1 align="center">Nazaha · نزاهة</h1>
<p align="center"><b>Exams you can trust.</b><br>
A secure online examination platform built for CSS404 Secure Programming at Alryada University for Science and Technology (RST).</p>

---

*Nazaha* is Arabic for **integrity**: the integrity of every exam, and the "I" in the CIA triad.

> Status: **planning**. The application code has not been written yet.

## What it does

| Role | Can |
|---|---|
| **Student** | Take scheduled exams, upload answer files, get a signed submission receipt, view published grades |
| **Instructor** | Build exams and question banks, schedule them, grade, publish results, review integrity reports |
| **Admin** | Manage users and roles, review the security event log, run the Security Evidence Center |

## What makes it different

- **Sealed exam papers.** Questions are stored encrypted and only released at the scheduled start time.
- **Tamper-evident grade ledger.** Every grade change is hash-chained and HMAC-signed, so any edit after publishing is detectable, along with who made it and when.
- **Signed submission receipts.** Proof of exactly what was submitted and when. Ends "the system lost my answer" disputes.
- **Exam integrity controls.** Per-student randomization, a server-side timer, one active session per attempt, optional hall access code or IP allow-list, per-student watermarking, and integrity-event reports.
- **Security Evidence Center.** Runs the security test suite live and computes security metrics (detection rate, false-positive rate, MTTR, defect density, attack-surface reduction) on the project itself.

## Security coverage (CSS404 Lectures 3–9)

| Lecture | Topic | Where it lives |
|---|---|---|
| L3 | Input validation & defensive programming | Allow-list schemas for every input, client + server validation, safe error handling |
| L4 | Buffer overflow & memory safety | Byte/range/bounds checks in the app + a supplementary C exercise built with ASan |
| L5 | Secure SDLC & security testing | STRIDE threat model, SAST/SCA/DAST in CI, vulnerability tracking, metrics |
| L6 | Authentication & cryptography | bcrypt, TOTP MFA, RBAC, hardened sessions, AES-GCM at rest, signatures, key rotation, HTTPS |
| L7 | File handling & OS security | Validated, renamed, isolated uploads; path-traversal defense; non-root containers |
| L8 | Web security & injection | Parameterized queries, output encoding, strict CSP, CSRF tokens, security headers, API authz |
| L9 | Malware prevention & resources | No dynamic execution, request/resource limits, hash-pinned dependencies, file integrity checks |

The full requirement-by-requirement mapping is in [`docs/`](docs/).

## Planned stack

Python 3.12 · Flask · PostgreSQL · Docker · pytest · GitHub Actions (Bandit, Semgrep, pip-audit, gitleaks, OWASP ZAP) · C + AddressSanitizer for the memory-safety exercise.

## Docs

- [Course requirements analysis](docs/01-course-requirements-analysis.md)
- [Project proposal](docs/02-project-proposal.md)

---

<sub>A student project at Alryada University for Science and Technology (RST). It is not an official university system. The university logo is used only to identify the institution this course project belongs to. All demo data and accounts are fictional.</sub>
