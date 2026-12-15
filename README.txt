eXamina - a secure online exam platform
CSS404 Secure Programming, Alryada University for Science and Technology
Instructor: Dr. Abdelrahman Swalem

Team
  Nourseen Tarek Mohamed   2301275   team leader, L5 and L6
  Malak Khaled Shetat      2301244   L3 and L8
  Ahmed Ibrahim Shibl      2301008   L4 and L9
  Moaz Mahmoud Elsayed     2301304   L7

Contents of this folder
  01_Source_Code/                   the Flask application, tests, C exercise, run.py, requirements
  02_Database/schema.sql            every table, with CHECK constraints and the append-only security log
  03_Technical_Report.pdf           architecture, features, security of each lecture (L3 to L9)
  04_Security_Testing_Report.pdf    86 test cases, findings with CVSS, scans before and after, metrics
  05_Project_Presentation.pptx      the presentation (speaker notes on every slide)
  06_Group_Contributions.pdf        who owns which lecture and code
  07_Security_Testing_Evidence/     threat model, input sources, findings log, raw scan outputs,
                                    test results, and the scripts that compute every number
  README.txt                        this file


1. REQUIREMENTS
---------------
  - Windows 10/11 (also works on Linux and macOS with the usual path changes)
  - Python 3.12 or newer
  - A browser
  Internet is needed only once, to install the Python packages.
  The C exercise (optional) needs gcc on Linux or WSL: see 01_Source_Code/c_memory_safety/README.md


2. INSTALL (once)
-----------------
  Open PowerShell in this folder and run:

    py -m venv .venv
    .\.venv\Scripts\python.exe -m pip install --require-hashes -r 01_Source_Code\requirements-dev.txt

  Every package is pinned to an exact version and its SHA-256 hash. If a downloaded package
  does not match its hash, pip refuses to install it.


3. CONFIGURATION
----------------
  Nothing to configure. On the first run the app creates, in 01_Source_Code\instance\ :
    - the SQLite database with fictional demo data
    - a random secret key and the encryption and signing keys (owner-only files)
    - a self-signed HTTPS certificate for localhost
    - the demo password file

  Demo password: to use the fictional password given below, set it BEFORE the first run
  (if the app has already run once, also add --reset when you start it, so the demo data
  is created again with this password):

    $env:EXAMINA_DEMO_PASSWORD = "Examina-Demo-2026"

  If you skip this, a random password is generated and written to
  01_Source_Code\instance\demo-password.txt


4. RUN
------
    cd 01_Source_Code
    ..\.venv\Scripts\python.exe run.py --lab

  Then open https://localhost:8443
  The certificate is self-signed, so the browser warns once: choose Advanced, then Proceed.
  "--lab" also turns on the Security Lab (see section 6). Without it, the Lab is off.
  "--reset" deletes the database and starts again with fresh demo data.


5. DEMO ACCOUNTS (all fictional)
--------------------------------
  Password for all accounts: Examina-Demo-2026   (if set as in section 3)

  sara.ahmed@rst.edu.eg       Student         (university ID 20230145; signs in with the ID too)
  youssef.adel@rst.edu.eg     Student
  laila.mansour@rst.edu.eg    Instructor      two-step verification
  hany.fouad@rst.edu.eg       Instructor      two-step verification
  omar.khaled@rst.edu.eg      Administrator   two-step verification

  Instructors and administrators set up two-step verification at their first sign-in:
  scan the QR code with any authenticator app (Google Authenticator, Microsoft Authenticator,
  Authy), then type the 6-digit code.

  Things to try:
    - Five wrong passwords on one account: it locks for 15 minutes.
    - Search for <script>alert(1)</script> : it is shown as text, never run.
    - As Sara, take "Lab test", then open the receipt: it is signed.
    - Open /lab/ : six challenges, each with one flaw planted on purpose.


6. SECURITY LAB (planted flaws, for teaching and measuring tools)
-----------------------------------------------------------------
  The Lab has six small pages, one per lecture, each with a flaw planted on purpose and marked
  SEEDED-<id> in the code. Each one sits next to the real page, where the same attack fails.
  It runs only with --lab, only on localhost, and uses its own database.
  Its flaws are the ground truth for the detection-rate metric, and are kept apart from the
  real findings in every report.


7. RUN THE TESTS
----------------
    cd 01_Source_Code
    ..\.venv\Scripts\python.exe -m pytest -q

  Expected: 177 passed. Each security test's name starts with its ID, e.g. test_TL6_14_...


8. REPRODUCE THE NUMBERS
------------------------
  The scripts that compute every number (make_test_catalog.py, metrics.py, cvss.py) are in
  07_Security_Testing_Evidence. They expect the layout of the project repository
  (03_Security/, 04_Documents/), so run them from a clone of the repository:

    git clone https://github.com/nourseen6/examina.git   (private: ask the team for access)
    .\.venv\Scripts\python.exe 03_Security\make_test_catalog.py
    .\.venv\Scripts\python.exe 03_Security\metrics.py

  The OWASP ZAP scans need Docker: 03_Security/scans/zap/run-zap.sh


All demo data, names, IDs and accounts are fictional. This is a course project, not an official
university system.
