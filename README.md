<p align="center">
  <img src="05_Web_Design/brand/examina-wordmark.svg" alt="eXamina" width="260">
</p>

<p align="center"><b>A secure online exam platform</b><br>
CSS404 Secure Programming · Alryada University for Science and Technology · Dr. Abdelrahman Swalem</p>

---

## What it is

eXamina runs university exams online for three roles: **student**, **instructor** and **administrator**.

- **Instructors** create exams with multiple-choice questions and a PDF handout.
- **Students** can enter only inside the exam's time window. Answers are saved to the server as they choose, and they get a **signed receipt**.
- **Instructors** review attempts, and every receipt is checked again against the database.
- Security from **Lectures 3 to 9** is built into each part, tested by **86 automated security test cases** (177 runs, all passing), and measured with scans **before and after** the fixes.

---

## Read in this order

| # | Open | What you will find |
|---|---|---|
| 1 | [**Presentation**](04_Documents/Presentation.pptx) | The project in 15 minutes, one part per team member |
| 2 | [**Technical Report**](04_Documents/Technical-Report.pdf) | Architecture, features with screenshots, and the security of each lecture (L3 to L9) with code |
| 3 | [**Threat Model**](03_Security/Threat-Model.pdf) | Assets, trust boundaries, data-flow diagram, abuse cases, STRIDE with risk before and after (248 → 91) |
| 4 | [**Input Sources**](03_Security/Input-Sources.pdf) | Every input the app accepts and the rule that checks it (Milestone 3) |
| 5 | [**Security Testing Report**](04_Documents/Security-Testing-Report.pdf) | The 86 test cases, the findings with CVSS, scans before and after, metrics, failed tests and fixes |
| 6 | [**Findings log**](03_Security/findings.csv) | Every real finding: when it was found, when it was fixed, and how |
| 7 | [**Scan outputs**](03_Security/scans/) | Raw Bandit, pip-audit, fuzzer, header and OWASP ZAP results, [before](03_Security/scans/before/) and [after](03_Security/scans/after/) |
| 8 | [**Test evidence**](03_Security/evidence/) | The JUnit results of every test run, the hash tamper test, and the C exercise outputs |
| 9 | [**C memory-safety exercise**](01_Source_Code/c_memory_safety/) | Four memory bugs in C, vulnerable and fixed, caught by AddressSanitizer (Milestone 4) |

---

## Where each lecture is

| Lecture | Presenter | Main code | Tests |
|---|---|---|---|
| **L3** Input validation | Malak | [`validation.py`](01_Source_Code/examina/validation.py), [`errors.py`](01_Source_Code/examina/errors.py) | TL3_01 to TL3_08 |
| **L4** Memory safety, integer overflow | Ahmed | [`__init__.py`](01_Source_Code/examina/__init__.py) (bounded URL integers), [`schema.sql`](02_Database/schema.sql) (CHECK constraints), [`c_memory_safety/`](01_Source_Code/c_memory_safety/) | TL4_01 to TL4_05 |
| **L5** Secure SDLC and testing | Nourseen | [`03_Security/`](03_Security/): threat model, scans, [`metrics.py`](03_Security/metrics.py), [`cvss.py`](03_Security/cvss.py) | TL5_01 to TL5_04 |
| **L6** Authentication, sessions, cryptography | Nourseen | [`auth.py`](01_Source_Code/examina/auth.py), [`passwords.py`](01_Source_Code/examina/passwords.py), [`crypto.py`](01_Source_Code/examina/crypto.py), [`exams.py`](01_Source_Code/examina/exams.py) (receipts) | TL6_01 to TL6_35 |
| **L7** File handling | Moaz | [`files.py`](01_Source_Code/examina/files.py) | TL7_01 to TL7_13 |
| **L8** Web security | Malak | [`web_security.py`](01_Source_Code/examina/web_security.py) (CSRF, CSP, headers), [`templates/`](01_Source_Code/examina/templates/) | TL8_01 to TL8_13 |
| **L9** Malware, resources, supply chain | Ahmed | [`files.py`](01_Source_Code/examina/files.py) (active content, hashes), [`config.py`](01_Source_Code/examina/config.py) (limits), [`requirements.txt`](01_Source_Code/requirements.txt) (hash-pinned) | TL9_01 to TL9_07 |

All tests are in [`01_Source_Code/tests/`](01_Source_Code/tests/). Each test's name starts with its ID, for example `test_TL6_14_sign_in_issues_a_new_token_fixation_fails`.

---

## Run it

Needs Windows, Python 3.12 or newer, and about two minutes. It runs on your own machine only (`localhost`). There is no public link on purpose: the Security Lab contains real, intentional vulnerabilities.

```powershell
git clone https://github.com/nourseen6/examina.git
cd examina
py -m venv .venv
.\.venv\Scripts\python.exe -m pip install --require-hashes -r 01_Source_Code\requirements-dev.txt
cd 01_Source_Code
..\.venv\Scripts\python.exe run.py --lab
```

1. Open **https://localhost:8443**. The certificate is self-signed, so the browser warns once: choose *Advanced → Proceed*.
2. The first run creates the database with fictional demo data, the keys and the certificate in `01_Source_Code/instance/`. That folder is never committed.
3. The demo password is generated into `01_Source_Code/instance/demo-password.txt`. To choose your own, set `EXAMINA_DEMO_PASSWORD` before the first run.

| Account | Role | Note |
|---|---|---|
| `sara.ahmed@rst.edu.eg` | Student | Password only |
| `laila.mansour@rst.edu.eg` | Instructor | Sets up two-step verification (any TOTP app) at first sign-in |
| `hany.fouad@rst.edu.eg` | Instructor | Same |
| `omar.khaled@rst.edu.eg` | Administrator | Same |

**Things to try:**

| Try this | What happens | Lecture |
|---|---|---|
| Five wrong passwords | The account locks for 15 minutes | L6 |
| Sign in as Laila | Two-step verification is required | L6 |
| Search for `<script>alert(1)</script>` | It is shown as text and never runs | L8 |
| Search for `' OR '1'='1` | Nothing extra is returned | L8 |
| Take *Lab test* as Sara, then open the receipt | A signed receipt with the answers' fingerprint | L6 |
| Open `/lab/` | Six challenges with planted flaws, next to the real pages where the same attack fails | L3 to L9 |

**Run all the tests:**

```powershell
cd 01_Source_Code
..\.venv\Scripts\python.exe -m pytest -q
```

Rebuild the generated tables and the PDFs (after changing code or documents):

```powershell
.\.venv\Scripts\python.exe 03_Security\make_test_catalog.py
.\.venv\Scripts\python.exe 03_Security\metrics.py
.\.venv\Scripts\python.exe 04_Documents\_source\build_pdfs.py
```

---

## Repository layout

| Folder | Contents |
|---|---|
| [`01_Source_Code/`](01_Source_Code/) | The Flask app ([`examina/`](01_Source_Code/examina/)), the [tests](01_Source_Code/tests/), the [C exercise](01_Source_Code/c_memory_safety/), [`run.py`](01_Source_Code/run.py) and the hash-pinned requirements |
| [`02_Database/`](02_Database/) | [`schema.sql`](02_Database/schema.sql): every table, with CHECK constraints and the append-only security log |
| [`03_Security/`](03_Security/) | Threat model, input sources, findings, scans, evidence, and the scripts that compute every number |
| [`04_Documents/`](04_Documents/) | The reports and the presentation. Markdown sources in [`_source/`](04_Documents/_source/) |
| [`05_Web_Design/brand/`](05_Web_Design/brand/) | Logo files |

Security reports and the vulnerability policy: [`SECURITY.md`](SECURITY.md).

---

## Team

| Name | Student ID | Lectures |
|---|---|---|
| Nourseen Tarek Mohamed (team leader) | 2301275 | L5, L6 |
| Malak Khaled Shetat | 2301244 | L3, L8 |
| Ahmed Ibrahim Shibl | 2301008 | L4, L9 |
| Moaz Mahmoud Elsayed | 2301304 | L7 |

<p align="center">
  <img src="05_Web_Design/brand/rst-university-logo.jpg" alt="Alryada University for Science and Technology" width="56"><br>
  <sub>A course project, not an official university system. All demo data and accounts are fictional.</sub>
</p>
