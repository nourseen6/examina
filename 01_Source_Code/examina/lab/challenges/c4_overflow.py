"""Lab challenge, Lecture 4: an integer that wraps around.

SEEDED-L4-01 (CWE-190: integer overflow / wraparound)
SEEDED-L4-02 (CWE-197: numeric truncation, CWE-839: range check without a lower bound)

Python ints never overflow, but data often passes through fixed-size C types
(a legacy library, a binary file format, a database column). ctypes reproduces
exactly what C does with an 8-bit signed value: it wraps silently.
The C programs of Step 6 (01_Source_Code/c_exercises/) show the same bug class with ASan.
"""
import ctypes

from flask import render_template, request

from .. import flag_for, login_required, solved

CHALLENGE = {
    "slug": "bonus-overflow",
    "title": "The bonus that wraps around",
    "lecture": 4, "difficulty": "Medium", "cwe": "CWE-190, CWE-197",
    "goal": "Your mark is 90 out of 100. Bonuses are limited to 10 marks. Make the grade board show more than 100.",
    "hint": "The bonus is stored the way an old C system stored it: one signed byte (int8_t). What is the range of a signed byte, and what does the check forget?",
    "root_cause": "Two mistakes together: the check has an upper bound but no lower bound, and the value is then "
                  "squeezed into a signed 8-bit type. -200 passes the check (it is below 10) and wraps to +56.",
    "vulnerable": 'bonus = int(request.form["bonus"])\n'
                  'if bonus > 10:                                 # no lower bound\n'
                  '    return "Bonus too large"\n'
                  'stored = ctypes.c_int8(bonus).value            # -200 wraps to 56\n'
                  'mark = 90 + stored',
    "secure": '# validation.int_in_range() in eXamina\n'
              'if not INT_RE.match(text):                     # digits only, at most 6 of them\n'
              '    raise ValidationError(...)\n'
              'number = int(text)\n'
              'if not low <= number <= high:                  # BOTH bounds, before any use\n'
              '    raise ValidationError(...)\n'
              '-- and the database: CHECK (marks BETWEEN 1 AND 100)',
    "blocked_by": "eXamina checks every number against both bounds before use (TL3_07, TL4_02), "
                  "caps the number of digits, and the database CHECK constraints are a second wall.",
}


def seed(conn, flag, _files):
    pass


def page_context():
    return {"base_mark": 90}


def register(bp):
    def add_bonus():
        text = request.form.get("bonus", "0")[:12]
        try:
            bonus = int(text)
        except ValueError:
            return render_template("lab/challenge.html", c=CHALLENGE, solved=solved(CHALLENGE["slug"]),
                                   bonus_error="Enter a whole number.", **page_context()), 400
        if bonus > 10:                                       # SEEDED-L4-02: upper bound only
            return render_template("lab/challenge.html", c=CHALLENGE, solved=solved(CHALLENGE["slug"]),
                                   bonus_error="Bonus too large: at most 10.", **page_context()), 400
        stored = ctypes.c_int8(bonus).value                  # SEEDED-L4-01: silent wraparound
        mark = 90 + stored
        flag = flag_for(CHALLENGE["slug"]) if mark > 100 else None
        return render_template("lab/challenge.html", c=CHALLENGE, solved=solved(CHALLENGE["slug"]),
                               bonus_in=bonus, bonus_stored=stored, new_mark=mark, result_flag=flag, **page_context())
    bp.add_url_rule(f"/{CHALLENGE['slug']}/bonus", "c4_bonus", login_required(add_bonus), methods=["POST"])
