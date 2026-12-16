# Security policy

eXamina is a course project (CSS404 Secure Programming, RST). It runs on `127.0.0.1` only and uses
fictional data. This file says how it is kept secure and where the evidence is.

## Reporting a problem

Open a private issue on the repository or contact the team leader. Please do not test anything
other than your own local copy. The Security Lab (`run.py --lab`) is **intentionally vulnerable**: its
flaws are labelled `SEEDED-<id>`, refuse any request that is not from localhost, and use a separate
database. They are teaching material, not bugs to report.

## How the code is kept secure

| Practice | Where |
|---|---|
| Threat model (STRIDE, Likelihood × Impact, abuse cases) | `03_Security/Threat-Model.pdf` |
| Every input source and its allow-list rule | `03_Security/Input-Sources.pdf` |
| Automated tests, at least 3 per lecture (L3 to L9) | `01_Source_Code/tests/`, catalog in the Security Testing Report |
| SAST: Bandit | `03_Security/scans/{before,after}/bandit.*` |
| SCA: pip-audit, hash-pinned dependencies (`--require-hashes`) | `01_Source_Code/requirements*.txt`, `03_Security/scans/*/pip-audit*.json` |
| DAST: OWASP ZAP baseline scan, signed in, before and after (the full active scan could not complete; see the testing report) | `03_Security/scans/{before,after}/zap/`, kit in `03_Security/scans/zap/` |
| Fuzzing: seeded random fuzzer | `01_Source_Code/tests/test_fuzz.py` |
| Memory safety (C exercise with ASan) | `01_Source_Code/c_memory_safety/`, evidence in `03_Security/evidence/c_memory_safety/` |
| Findings log: detected, triaged, fixed, verified | `03_Security/findings.csv` (times in UTC) |

## Supported configuration

- Python 3.12 or newer.
- Install with `pip install --require-hashes -r 01_Source_Code/requirements.txt`.
- Secrets and keys are created on the first run in `01_Source_Code/instance/`, which is never committed:
    - the Flask secret key
    - the AES-256-GCM data key
    - the HMAC signing key
    - the demo password
    - the localhost certificate
- Do not run eXamina on a public interface. Production would need:
    - a real certificate (HSTS is then sent automatically);
    - a production WSGI server behind a reverse proxy;
    - shared rate-limit storage;
    - a key management service.
