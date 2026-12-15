"""Input validation with allow lists (Lecture 3).

Rule: describe what good input looks like, and reject everything else.
The browser checks the same rules (HTML pattern/maxlength) only to help the
user. The server never trusts them: these functions are the real gate.

Every pattern uses [0-9] and re.ASCII on purpose. In Python, \\d also matches
Arabic-Indic digits such as "٢٠٢٣٠١٤٥", which would slip past an "8 digits" rule.
"""
import re
import unicodedata

UNIVERSITY_ID_RE = re.compile(r"^[0-9]{8}$", re.ASCII)
EMAIL_RE = re.compile(r"^[a-z0-9._-]{2,40}@rst\.edu\.eg$", re.ASCII)
# Latin or Arabic letters, then letters, spaces, dot, apostrophe or hyphen.
NAME_RE = re.compile(r"^[A-Za-zء-ي][A-Za-zء-ي .'-]{1,59}$")
TOTP_CODE_RE = re.compile(r"^[0-9]{6}$", re.ASCII)

MAX_IDENTIFIER = 64   # Lecture 4: length limits before any processing


class ValidationError(ValueError):
    """Raised with a message that is safe to show to the user."""


def clean_text(value, max_len: int) -> str:
    """Basic shape check for any text field: a string, bounded, no control characters."""
    if not isinstance(value, str):
        raise ValidationError("A required field is missing.")
    value = unicodedata.normalize("NFKC", value).strip()
    if len(value) > max_len:
        raise ValidationError("One of the fields is too long.")
    if any(unicodedata.category(ch) == "Cc" for ch in value):
        raise ValidationError("One of the fields contains characters that are not allowed.")
    return value


def university_id(value) -> str:
    value = clean_text(value, 8)
    if not UNIVERSITY_ID_RE.match(value):
        raise ValidationError("University ID must be exactly 8 digits.")
    return value


def email(value) -> str:
    value = clean_text(value, 80).lower()
    if not EMAIL_RE.match(value):
        raise ValidationError("Use your university email, ending in @rst.edu.eg.")
    return value


def full_name(value) -> str:
    value = " ".join(clean_text(value, 60).split())  # collapse repeated spaces
    if not NAME_RE.match(value):
        raise ValidationError("Name can contain letters, spaces, dots, apostrophes and hyphens only (2 to 60).")
    return value


def login_identifier(value) -> tuple[str, str]:
    """Sign-in accepts a university ID or a university email. Returns (kind, value)."""
    value = clean_text(value, MAX_IDENTIFIER)
    if UNIVERSITY_ID_RE.match(value):
        return "university_id", value
    lowered = value.lower()
    if EMAIL_RE.match(lowered):
        return "email", lowered
    raise ValidationError("bad identifier")


def totp_code(value) -> str:
    value = clean_text(value, 12).replace(" ", "")
    if not TOTP_CODE_RE.match(value):
        raise ValidationError("Enter the 6-digit code from your authenticator app.")
    return value


# ---------------------------------------------------------------- Step 3: exams, questions, search

TITLE_RE = re.compile(r"^[A-Za-z0-9ء-ي][A-Za-z0-9ء-ي .,:()'&/-]{2,79}$")
DATETIME_LOCAL_RE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}$", re.ASCII)
INT_RE = re.compile(r"^-?[0-9]{1,6}$", re.ASCII)


def exam_title(value) -> str:
    value = " ".join(clean_text(value, 80).split())
    if not TITLE_RE.match(value):
        raise ValidationError("Title: 3 to 80 letters, digits, spaces and . , : ( ) ' & / - only.")
    return value


def int_in_range(value, low: int, high: int, label: str) -> int:
    """Lecture 3 and 4: a number must be a number, and inside its range, before any use.
    The regex caps the digits, so a 5000-digit number is refused before int() runs."""
    if isinstance(value, bool):          # True is an int in Python: refuse it explicitly
        raise ValidationError(f"{label} must be a whole number.")
    if isinstance(value, int):
        number = value
    else:
        text = clean_text(value, 7)
        if not INT_RE.match(text):
            raise ValidationError(f"{label} must be a whole number.")
        number = int(text)
    if not low <= number <= high:
        raise ValidationError(f"{label} must be between {low} and {high}.")
    return number


def local_datetime(value) -> str:
    """The HTML datetime-local format, e.g. 2026-12-20T10:00."""
    value = clean_text(value, 16)
    if not DATETIME_LOCAL_RE.match(value):
        raise ValidationError("Choose a valid start date and time.")
    return value


def question_text(value, label: str = "Question", max_len: int = 500) -> str:
    value = clean_text(value, max_len)
    if len(value) < 1 or (label == "Question" and len(value) < 5):
        raise ValidationError(f"{label} is too short.")
    return value


def search_query(value) -> str:
    """Search text: short, plain. It is always passed to SQL as a parameter."""
    value = " ".join(clean_text(value or "", 60).split())
    return value
