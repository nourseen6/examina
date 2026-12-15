"""Lab challenge, Lecture 6: fast, unsalted password hashes and a key in the code.

SEEDED-L6-01 (CWE-916/CWE-328: passwords stored as unsalted MD5)
SEEDED-L6-02 (CWE-798: hard-coded credential in source code)
SEEDED-L6-03 (CWE-530/CWE-538: a database backup left in a public folder)
"""
import hashlib

from flask import Response, render_template, request

from .. import flag_for, lab_db, login_required, solved

LAB_ADMIN_TOKEN = "labadmin-2026-static-token"               # SEEDED-L6-02: hard-coded secret (Bandit B105)
WEAK_PASSWORD = "sunshine2024"                               # a common password, crackable from a wordlist

CHALLENGE = {
    "slug": "weak-hashes",
    "title": "The backup with weak password hashes",
    "lecture": 6, "difficulty": "Medium", "cwe": "CWE-916, CWE-538, CWE-798",
    "goal": "Someone left a database backup on the lab's server. Use it to sign in to the lab staff portal as dr.lab.",
    "hint": "Look at the length of the hashes. A 32-character hex hash with no salt can often be looked up in a wordlist of common passwords.",
    "root_cause": "MD5 is fast (billions of guesses per second on a GPU) and there is no salt, so identical passwords "
                  "have identical hashes and precomputed tables work. The backup should never have been downloadable.",
    "vulnerable": 'stored = hashlib.md5(password.encode()).hexdigest()   # fast, no salt\n'
                  'LAB_ADMIN_TOKEN = "labadmin-2026-static-token"        # secret in the code',
    "secure": '# passwords.py in eXamina\n'
              'bcrypt.hashpw(password.encode(), bcrypt.gensalt(rounds=12))  # slow + unique salt\n'
              '# + common passwords refused at sign-up, lockout after 5 failures,\n'
              '# keys in instance/keys/ (outside the code and outside git)',
    "blocked_by": "eXamina stores bcrypt hashes with a unique salt and cost 12 (TL6_01, TL6_05), refuses common "
                  "passwords (TL6_06), locks accounts after 5 failures (TL6_07), and keeps keys out of the code (TL6_21).",
}


def _md5(text):
    return hashlib.md5(text.encode()).hexdigest()            # SEEDED-L6-01: weak hash (Bandit B324)


def seed(conn, flag, _files):
    conn.execute("CREATE TABLE IF NOT EXISTS lab_staff (email TEXT PRIMARY KEY, md5 TEXT)")
    conn.executemany("INSERT OR REPLACE INTO lab_staff VALUES (?, ?)", [
        ("dr.lab@lab.rst.edu.eg", _md5(WEAK_PASSWORD)),
        ("ta.lab@lab.rst.edu.eg", _md5("x7#Qm!r9Lp2$wZ4v")),
    ])


def page_context():
    return {}


def register(bp):
    slug = CHALLENGE["slug"]

    def backup():                                            # SEEDED-L6-03: backup in a public place
        rows = lab_db().execute("SELECT email, md5 FROM lab_staff").fetchall()
        body = "-- lab_staff backup (fictional)\nemail,password_md5\n" + "\n".join(f"{r['email']},{r['md5']}" for r in rows)
        return Response(body + "\n", mimetype="text/plain")

    def staff_login():
        email = request.form.get("email", "")[:80]
        password = request.form.get("password", "")[:80]
        row = lab_db().execute("SELECT md5 FROM lab_staff WHERE email = ?", (email,)).fetchone()
        ok = row is not None and row["md5"] == _md5(password)
        return render_template("lab/challenge.html", c=CHALLENGE, solved=solved(slug),
                               login_ok=ok, login_tried=True,
                               result_flag=flag_for(slug) if ok and email.startswith("dr.lab") else None)

    bp.add_url_rule(f"/{slug}/backup.sql", "c6_backup", login_required(backup))
    bp.add_url_rule(f"/{slug}/staff-login", "c6_login", login_required(staff_login), methods=["POST"])
