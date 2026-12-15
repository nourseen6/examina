"""Lab challenge, Lecture 3: validation that lives only in the browser.

SEEDED-L3-01 (CWE-602: client-side enforcement of server-side security)
SEEDED-L3-02 (CWE-915: mass assignment of the role field)
"""
from flask import g, render_template, request

from .. import flag_for, lab_db, solved

CHALLENGE = {
    "slug": "trust-the-browser",
    "title": "The sign-up that trusts the browser",
    "lecture": 3, "difficulty": "Easy", "cwe": "CWE-602, CWE-915",
    "goal": "The lab's sign-up form only lets you register as a student. Register as an instructor.",
    "hint": "The role list is disabled in the page, not on the server. What does the server receive if you change the page?",
    "root_cause": "All the checks (the 8-digit pattern, the length, the locked role) exist only in the HTML. "
                  "The server stores whatever arrives, including a role field the user should never control.",
    "vulnerable": 'role = request.form.get("role", "student")      # whatever the browser sent\n'
                  'db.execute("INSERT INTO lab_accounts (uni_id, name, role) VALUES (?, ?, ?)",\n'
                  '           (request.form["uni_id"], request.form["name"], role))',
    "secure": '# routes/auth.py in eXamina: the role is not a form field at all\n'
              'if "role" in request.form or "is_admin" in request.form:\n'
              '    log_event("signup_role_tampering", "warning", ...)\n'
              'db.execute("INSERT INTO users (..., role) VALUES (?, ?, ?, ?, \'student\')", ...)\n'
              '# and validation.university_id() checks ^[0-9]{8}$ on the server',
    "blocked_by": "eXamina ignores any role sent by the browser, logs the attempt (test TL3_05), and validates "
                  "every field again on the server (TL3_04).",
}


def seed(conn, flag, _files):
    conn.execute("CREATE TABLE IF NOT EXISTS lab_accounts (id INTEGER PRIMARY KEY, uni_id TEXT, name TEXT, role TEXT)")


def page_context():
    return {"accounts": lab_db().execute("SELECT * FROM lab_accounts ORDER BY id DESC LIMIT 5").fetchall()}


def register(bp):
    def signup():
        role = request.form.get("role", "student")          # SEEDED-L3-02: role taken from the client
        uni_id = request.form.get("uni_id", "")              # SEEDED-L3-01: no server-side checks at all
        name = request.form.get("name", "")
        lab_db().execute("INSERT INTO lab_accounts (uni_id, name, role) VALUES (?, ?, ?)", (uni_id[:200], name[:200], role[:40]))
        lab_db().commit()
        flag = flag_for(CHALLENGE["slug"]) if role != "student" else None
        return render_template("lab/challenge.html", c=CHALLENGE, solved=solved(CHALLENGE["slug"]),
                               result_flag=flag, created_role=role, **page_context())
    from .. import login_required
    bp.add_url_rule(f"/{CHALLENGE['slug']}/signup", "c3_signup", login_required(signup), methods=["POST"])
