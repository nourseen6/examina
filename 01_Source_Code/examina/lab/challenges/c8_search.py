"""Lab challenge, Lecture 8: a search box built by string concatenation.

SEEDED-L8-01 (CWE-89: SQL injection)
SEEDED-L8-02 (CWE-79: reflected XSS, the search text is echoed with |safe)
"""
from flask import render_template, request

from .. import lab_db, login_required, solved

CHALLENGE = {
    "slug": "search-everything",
    "title": "The search that tells everything",
    "lecture": 8, "difficulty": "Easy", "cwe": "CWE-89, CWE-79",
    "goal": "The student search shows only students who agreed to be listed. Find the flag hidden in another table of the lab database.",
    "hint": "Try a single quote first and read the error. Then think about UNION SELECT and the table sqlite_master.",
    "root_cause": "The search text is pasted into the SQL string, so the user writes part of the query. "
                  "The same text is also put back in the page with |safe, so HTML and scripts in it run.",
    "vulnerable": 'sql = "SELECT name, email FROM lab_students WHERE listed = 1 AND name LIKE \'%" + q + "%\'"\n'
                  'rows = db.execute(sql)\n'
                  '<p>Results for {{ q | safe }}</p>',
    "secure": '# routes/dashboard.py in eXamina\n'
              'query("... WHERE e.title LIKE ? ESCAPE \'\\\\\' ...", (like_pattern(q), ...))\n'
              '# like_pattern() also escapes % and _\n'
              '<p>Results for "{{ q }}"</p>   {# autoescaped: <script> stays text #}',
    "blocked_by": "eXamina uses parameterized queries everywhere and escapes LIKE wildcards (TL8_01, TL8_02); "
                  "Jinja autoescaping and the Content-Security-Policy stop the XSS (TL8_03, TL8_04).",
}


def seed(conn, flag, _files):
    conn.execute("CREATE TABLE IF NOT EXISTS lab_students (name TEXT, email TEXT, listed INTEGER)")
    conn.execute("CREATE TABLE IF NOT EXISTS lab_vault (label TEXT, secret TEXT)")
    conn.executemany("INSERT INTO lab_students VALUES (?, ?, ?)", [
        ("Lina Fathy", "lina.fathy@lab.rst.edu.eg", 1), ("Hassan Ali", "hassan.ali@lab.rst.edu.eg", 1),
        ("Rana Samir", "rana.samir@lab.rst.edu.eg", 0), ("Tarek Omar", "tarek.omar@lab.rst.edu.eg", 1)])
    conn.execute("INSERT INTO lab_vault VALUES (?, ?)", ("challenge flag", flag))


def page_context():
    return {}


def register(bp):
    def search():
        q = request.args.get("q", "")[:300]
        sql = ("SELECT name, email FROM lab_students WHERE listed = 1 AND name LIKE '%" + q + "%'")  # SEEDED-L8-01 (Bandit B608)
        error, rows = None, []
        try:
            rows = lab_db().execute(sql).fetchall()
        except Exception as exc:                             # the raw database error is shown: a second mistake
            error = str(exc)
        return render_template("lab/challenge.html", c=CHALLENGE, solved=solved(CHALLENGE["slug"]),
                               q=q, rows=rows, sql_error=error, searched=True)
    bp.add_url_rule(f"/{CHALLENGE['slug']}/search", "c8_search", login_required(search))
