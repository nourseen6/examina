"""Lab challenge, Lecture 9: a grade formula that runs as Python code.

SEEDED-L9-01 (CWE-95: eval injection, untrusted text executed as code)

This is remote code execution on purpose. It is why the lab answers only to
127.0.0.1 and is off unless started with --lab.
"""
from flask import render_template, request

from .. import flag_for, login_required, solved

CHALLENGE = {
    "slug": "formula-runner",
    "title": "The grade formula that runs code",
    "lecture": 9, "difficulty": "Hard", "cwe": "CWE-95, CWE-94",
    "goal": "Instructors can scale marks with a formula such as  mark * 1.1 . Read the secret LAB_SECRET stored in the server's settings.",
    "hint": "The formula is evaluated as Python. Python can import modules from inside an expression.",
    "root_cause": "eval() runs any Python expression, not just arithmetic. Anything the server process can do, the "
                  "person typing the formula can do: read settings, read files, run commands.",
    "vulnerable": 'result = eval(request.form["formula"], {"mark": 80})   # runs any Python',
    "secure": '# eXamina never executes user input:\n'
              '# - no eval/exec/pickle on user data (checked by Bandit in the scan)\n'
              '# - numbers are parsed with a strict regex, then int()\n'
              '# - if formulas were needed: a tiny parser that allows only + - * / and numbers',
    "blocked_by": "eXamina has no eval, exec or pickle on user data; Bandit's B307 check would flag one. "
                  "All input is parsed into fixed types (Lecture 9: safe parsing of untrusted data).",
}

LAB_SECRET = None   # filled at start-up from the lab database


def seed(conn, flag, _files):
    pass


def page_context():
    return {}


def register(bp):
    def run_formula():
        global LAB_SECRET
        LAB_SECRET = flag_for(CHALLENGE["slug"])
        formula = request.form.get("formula", "")[:300]
        try:
            result = eval(formula, {"mark": 80})             # SEEDED-L9-01 (Bandit B307)
        except Exception as exc:
            result = f"Error: {exc.__class__.__name__}"
        return render_template("lab/challenge.html", c=CHALLENGE, solved=solved(CHALLENGE["slug"]),
                               formula=formula, formula_result=str(result)[:500])
    bp.add_url_rule(f"/{CHALLENGE['slug']}/run", "c9_run", login_required(run_formula), methods=["POST"])
