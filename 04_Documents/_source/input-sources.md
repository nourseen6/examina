# Input sources and their rules (Lecture 3, Milestone 3)

Every place where data from outside enters eXamina, the allow-list rule it must pass, the attacks the
rule prevents, and the test that sends bad input to it. Rules live in `examina/validation.py` unless
named otherwise. All checks run on the server; the browser's `pattern`/`maxlength` attributes are only
for the user's convenience (the Security Lab challenge "trust-the-browser" shows why).

**Before any field rule:**
1. The whole request is limited to 5 MB (`MAX_CONTENT_LENGTH`), and answer JSON to 1 KB.
2. Every text goes through `clean_text`: it must be a string, NFKC-normalised, trimmed, within the length limit, and with no control characters.
3. POST requests must carry a valid CSRF token.

## Forms

| Source | Field | Rule (allow-list) | Prevents | Rejection test |
|---|---|---|---|---|
| `POST /signup` | `university_id` | `^[0-9]{8}$` | Injection, junk ids | TL3_04 |
| | `email` | `^[a-z0-9._-]{2,40}@rst\.edu\.eg$` (university domain only) | Outside sign-ups, header injection | TL3_04 |
| | `full_name` | `^[A-Za-zء-ي][A-Za-zء-ي .'-]{1,59}$` (Arabic or Latin letters) | XSS payloads, overlong text | TL3_04 |
| | `password` | Policy: 12 to 72 bytes, not mostly one character, no name/email/id inside | Weak passwords, bcrypt 72-byte truncation | TL6_06 |
| | `role`, `is_admin`, any extra field | **Ignored**, and the attempt is logged (`signup_role_tampering`) | Mass assignment | TL3_05 |
| `POST /login` | `identifier` | ≤ 64 characters, then the student-id rule or the e-mail rule | Injection, enumeration by error text | TL6_08 |
| | `password` | Checked only with `bcrypt.checkpw`; never logged or echoed | Credential leaks | TL6_07 |
| `POST /mfa`, `/mfa/setup` | `code` | `^[0-9]{6}$`; the current 30 s step or one either side (clock drift), and newer than the last step used | Replay, brute force (with lockout) | TL6_19 |
| `POST /instructor/exams/new`, `/edit` | `title` | `^[A-Za-z0-9ء-ي][A-Za-z0-9ء-ي .,:()'&/-]{2,79}$` | XSS, overlong text | TL3_07, TL4_04 |
| | `course_id` | Integer 1 to 100 000, and a course the instructor teaches | IDOR, overflow | TL3_07 |
| | `starts_at` | `^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}$`, a real date, converted from Cairo time to UTC | Format confusion | TL3_07 |
| | `duration_min` | Integer 5 to 180 (`^-?[0-9]{1,6}$` first, `bool` rejected) | Integer overflow, negative time | TL3_07, TL4_04 |
| `POST /instructor/exams/<id>/questions` | `body` | Text 5 to 500 characters | Overlong text; output is escaped | TL8_04 |
| | `option_1..4` | Text 1 to 200 characters each | Same | TL3_07 |
| | `correct_option` | Integer 1 to 4 | Out-of-range key | TL4_01 |
| | `marks` | Integer 1 to 100 | Score overflow | TL4_01 |
| `POST /exams/<id>/answer-sheet`, `/instructor/exams/<id>/attachment` | `pdf` (file) | `.pdf` name, ≤ 4 MB counted while reading, `%PDF-` magic bytes, `%%EOF`, no active content, stored under a random name | Malware, web shells, path traversal, DoS | TL7_01 to TL7_04, TL9_05 |
| `POST /admin/users/<id>/active` | (no field) | The server flips the state itself; the id comes from the bounded URL; refused on your own account (409); disabling deletes all that user's sessions | Mass assignment, self-lockout | TL9_04 |
| Every POST | `csrf_token` | HMAC of a cookie seed and the session, compared with `compare_digest` | CSRF | TL8_05, TL8_06 |

## JSON API

| Source | Field | Rule | Prevents | Test |
|---|---|---|---|---|
| `POST /api/exams/<id>/answers` | the body | ≤ 1 KB before parsing; must be an object with exactly `question_id` and `option` | Mass assignment, memory abuse | TL3_08, TL9_07 |
| | `question_id` | Integer 1 to 10⁹, `bool` rejected, must belong to this exam | Tampering with another exam | TL3_08 |
| | `option` | Integer 1 to 4, `bool` rejected | Out-of-range answers | TL3_08 |
| | header `X-CSRF-Token` | As above | CSRF | TL8_07 |

## URL parts and query strings

| Source | Rule | Prevents | Test |
|---|---|---|---|
| `<int:id>` in every route | `BoundedIntConverter`: digits only, 0 to 2³¹−1, else 404 | Overflow crash (R2), injection | TL4_03, fuzzer |
| `?q=` question number in the room | Integer 1 to number of questions, else 404 + `bounds_rejected` | Out-of-bounds read | TL4_02 |
| `?q=` search (dashboard, admin) | ≤ 60 characters, spaces collapsed, passed as an SQL parameter, `%` and `_` escaped, ≤ 50 results | SQL injection, LIKE abuse, DoS | TL8_01, TL8_02, TL8_03 |
| `?m=` notice on the sign-in page | Looked up in a fixed dictionary; unknown keys show nothing | Reflected text injection | none needed (fixed dictionary) |
| `?upload=` after an upload | Only compared with `ok` / `rejected` | Reflected text | none needed |

## Cookies and headers

| Source | Rule | Prevents | Test |
|---|---|---|---|
| `__Host-examina_session` | Looked up by SHA-256; expires after 30 min idle or 8 h; rotated at sign-in | Fixation, theft from the DB | TL6_13, TL6_14, TL6_16 |
| `__Host-examina_csrf` | Must be exactly 43 characters, otherwise replaced | CSRF seed forgery | TL8_09 |
| `Host` | Only used to decide whether HSTS is sent | Header tricks | TL8_10b |
| Client IP | Used for rate limits and logs only | Brute force | TL6_09, TL9_03 |

## What eXamina never takes from the user

- **A role:** it comes only from the database.
- **A score, a time, or a correct answer:** these are always computed on the server.
- **A file path:** stored names are random hex.
- **A redirect target:** redirects use `url_for`.
- **Anything that is executed:** there is no `eval`, shell or pickle.
