"""Fictional demo data. No real people, IDs or emails (assignment rule).

Demo accounts (also listed in README.txt for the graders):
    student     sara.ahmed@rst.edu.eg
    instructor  laila.mansour@rst.edu.eg
    admin       omar.khaled@rst.edu.eg
All demo accounts share one demo password. It is NOT in the source code
(finding R1, CWE-798): it comes from the EXAMINA_DEMO_PASSWORD environment
variable, or is generated once per install into instance/demo-password.txt
(readable by the owner only).
"""
import os
import secrets
from datetime import datetime, timedelta, timezone
from pathlib import Path

from . import exams as exam_rules
from .db import get_db
from .passwords import hash_password

DEMO_PASSWORD_FILE = "demo-password.txt"   # nosec B105: a file name, not a password (triaged as false positive R10)


def demo_password(instance_path: str | Path) -> str:
    """The shared demo password: from the environment, else generated once and kept in instance/."""
    from_env = os.environ.get("EXAMINA_DEMO_PASSWORD")
    if from_env:
        return from_env
    path = Path(instance_path) / DEMO_PASSWORD_FILE
    if path.exists():
        return path.read_text(encoding="utf-8").strip()
    password = "Demo-" + secrets.token_urlsafe(12)            # 5 + 16 characters, 96 random bits
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(password + "\n")
    return password

USERS = [
    # (university_id, full_name, email, role)
    (None, "Omar Khaled", "omar.khaled@rst.edu.eg", "admin"),
    (None, "Dr. Laila Mansour", "laila.mansour@rst.edu.eg", "instructor"),
    (None, "Dr. Hany Fouad", "hany.fouad@rst.edu.eg", "instructor"),
    ("20230145", "Sara Ahmed", "sara.ahmed@rst.edu.eg", "student"),
    ("20230188", "Youssef Adel", "youssef.adel@rst.edu.eg", "student"),
    ("20230212", "Mariam Hassan", "mariam.hassan@rst.edu.eg", "student"),
    ("20230267", "Karim Nabil", "karim.nabil@rst.edu.eg", "student"),
]

COURSES = [
    ("CSS404", "Secure Programming"),
    ("CSC301", "Databases"),
    ("CSN220", "Computer Networks"),
]

QUESTIONS = {
    "CSS404": [
        ("Which defense stops SQL injection most reliably?",
         ("Escaping quotes by hand", "Parameterized queries", "A deny list of keywords", "Client-side validation"), 2),
        ("What does a unique salt protect against?",
         ("Rainbow table attacks", "Phishing", "Session fixation", "CSRF"), 1),
        ("Which header stops other sites from framing your pages?",
         ("Content-Length", "X-Frame-Options", "Accept-Language", "ETag"), 2),
        ("What is TOCTOU?",
         ("A hashing algorithm", "A race between checking and using a resource", "A type of XSS", "A TLS version"), 2),
        ("Which tool type reads source code without running it?",
         ("DAST", "SCA", "SAST", "Fuzzer"), 3),
    ],
    "CSC301": [
        ("Which normal form removes partial dependencies?",
         ("1NF", "2NF", "3NF", "BCNF"), 2),
        ("Which SQL clause filters groups?",
         ("WHERE", "ORDER BY", "HAVING", "LIMIT"), 3),
        ("A foreign key enforces...",
         ("Uniqueness", "Referential integrity", "Encryption", "Indexing"), 2),
    ],
    "CSN220": [
        ("Which layer does TCP belong to?",
         ("Network", "Transport", "Session", "Data link"), 2),
        ("What port does HTTPS use by default?",
         ("80", "21", "443", "8080"), 3),
        ("Which protocol resolves names to IP addresses?",
         ("DHCP", "ARP", "DNS", "ICMP"), 3),
    ],
}


def _utc(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%d %H:%M:%S")


def seed(password: str) -> None:
    conn = get_db()

    user_ids = {}
    for uni_id, name, email, role in USERS:
        # A fresh salt per user: same password, different stored hash (Lecture 6).
        pw_hash = hash_password(password)
        cur = conn.execute(
            "INSERT INTO users (university_id, full_name, email, password_hash, role) VALUES (?, ?, ?, ?, ?)",
            (uni_id, name, email, pw_hash, role),
        )
        user_ids[email] = cur.lastrowid

    course_ids = {}
    for code, title in COURSES:
        course_ids[code] = conn.execute(
            "INSERT INTO courses (code, title) VALUES (?, ?)", (code, title)).lastrowid

    students = [user_ids[email] for (_u, _n, email, role) in USERS if role == "student"]
    for sid in students:
        for cid in course_ids.values():
            conn.execute("INSERT INTO enrollments (student_id, course_id) VALUES (?, ?)", (sid, cid))

    now = datetime.now(timezone.utc).replace(microsecond=0)
    laila = user_ids["laila.mansour@rst.edu.eg"]
    hany = user_ids["hany.fouad@rst.edu.eg"]
    exams = [
        # (course, instructor, title, starts_at, duration, status)
        ("CSS404", laila, "Final exam", now + timedelta(days=8), 90, "published"),
        ("CSC301", hany, "Lab test", now - timedelta(minutes=10), 45, "published"),
        ("CSN220", hany, "Quiz 2", now - timedelta(days=18), 20, "results_out"),
        ("CSS404", laila, "Midterm practice", now + timedelta(days=3), 30, "draft"),
    ]
    exam_ids = {}
    for code, instructor, title, starts, duration, status in exams:
        exam_id = conn.execute(
            "INSERT INTO exams (course_id, instructor_id, title, starts_at, duration_min, status) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (course_ids[code], instructor, title, _utc(starts), duration, status),
        ).lastrowid
        exam_ids[title] = exam_id
        for pos, (body, options, correct) in enumerate(QUESTIONS[code], start=1):
            content, answer_key = exam_rules.encrypt_question(exam_id, body, list(options), correct)
            conn.execute("INSERT INTO questions (exam_id, position, content, answer_key) VALUES (?, ?, ?, ?)",
                         (exam_id, pos, content, answer_key))

    # Sara took Quiz 2: a finished attempt with a signed receipt, graded on the server.
    quiz = conn.execute("SELECT * FROM exams WHERE id = ?", (exam_ids["Quiz 2"],)).fetchone()
    sara = user_ids["sara.ahmed@rst.edu.eg"]
    attempt_id = conn.execute("INSERT INTO attempts (exam_id, student_id, started_at) VALUES (?, ?, ?)",
                              (quiz["id"], sara, quiz["starts_at"])).lastrowid
    q_ids = [r["id"] for r in conn.execute("SELECT id FROM questions WHERE exam_id = ? ORDER BY position", (quiz["id"],))]
    for qid, choice in zip(q_ids, (2, 3, 1)):          # two right, one wrong
        conn.execute("INSERT INTO answers (attempt_id, question_id, chosen_option) VALUES (?, ?, ?)",
                     (attempt_id, qid, choice))
    conn.commit()
    attempt = conn.execute("SELECT * FROM attempts WHERE id = ?", (attempt_id,)).fetchone()
    exam_rules.finalize(attempt, quiz)

    conn.execute(
        "INSERT INTO security_log (event, severity, detail) VALUES (?, ?, ?)",
        ("database_seeded", "info", "Fictional demo data loaded"),
    )
    conn.commit()
