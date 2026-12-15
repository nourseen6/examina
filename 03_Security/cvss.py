"""CVSS v3.1 base scores for the real findings, computed with the official
formula (FIRST, CVSS v3.1 specification, section 7.1), so no score is
typed by hand. The vectors are our own assessment, explained in the
Security Testing Report.

    ..\\.venv\\Scripts\\python.exe 03_Security\\cvss.py
"""
import math

W = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "UI": {"N": 0.85, "R": 0.62},
    "C": {"H": 0.56, "L": 0.22, "N": 0.0},
    "I": {"H": 0.56, "L": 0.22, "N": 0.0},
    "A": {"H": 0.56, "L": 0.22, "N": 0.0},
}
PR = {"U": {"N": 0.85, "L": 0.62, "H": 0.27}, "C": {"N": 0.85, "L": 0.68, "H": 0.5}}

# id -> (vector, one-line reason)
VECTORS = {
    "R1": ("AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N",
           "Anyone who reads the source can sign in as a demo student; staff still need 2FA"),
    "R2": ("AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L",
           "Any visitor triggers an unhandled exception (500); the generic error page leaks nothing"),
    "R3": ("AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N",
           "Without CSP / X-Frame-Options the pages can be framed (clickjacking) and XSS has no second wall"),
    "R4": ("AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
           "The exact server and Python versions are shown to everyone"),
    "R5": ("AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:H/A:N",
           "A forged POST from another site; SameSite=Lax already blocks most cases, hence AC:H"),
    "R6": ("AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:H",
           "A substituted package at install time runs code; needs a compromised index or mirror"),
    "R7": ("AV:L/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:H",
           "Known pip issues when installing a malicious package; local developer tool"),
    "R8": ("AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N",
           "A third party sees every visit and could change the CSS if compromised"),
    "R9": ("AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
           "Missing cross-origin isolation; only matters together with a side-channel bug"),
}


def roundup(x: float) -> float:
    i = round(x * 100000)
    return i / 100000.0 if i % 10000 == 0 else (math.floor(i / 10000) + 1) / 10.0


def score(vector: str) -> float:
    m = dict(part.split(":") for part in vector.split("/"))
    iss = 1 - (1 - W["C"][m["C"]]) * (1 - W["I"][m["I"]]) * (1 - W["A"][m["A"]])
    changed = m["S"] == "C"
    impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if changed else 6.42 * iss
    exploit = 8.22 * W["AV"][m["AV"]] * W["AC"][m["AC"]] * PR[m["S"]][m["PR"]] * W["UI"][m["UI"]]
    if impact <= 0:
        return 0.0
    return roundup(min(1.08 * (impact + exploit), 10)) if changed else roundup(min(impact + exploit, 10))


def band(s: float) -> str:
    return "None" if s == 0 else "Low" if s < 4 else "Medium" if s < 7 else "High" if s < 9 else "Critical"


def table() -> list[tuple[str, str, float, str, str]]:
    return [(fid, v, score(v), band(score(v)), why) for fid, (v, why) in VECTORS.items()]


if __name__ == "__main__":
    # Self-check against published examples from the CVSS v3.1 user guide.
    assert score("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") == 9.8
    assert score("AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N") == 6.1
    assert score("AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") == 8.4
    for row in table():
        print(f"{row[0]:4} {row[2]:4} {row[3]:8} CVSS:3.1/{row[1]}")
