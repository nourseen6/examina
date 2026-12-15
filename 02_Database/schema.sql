-- eXamina database schema (SQLite)
--
-- Defense in depth: the server validates every input first (Lecture 3),
-- and these CHECK constraints are a second wall in the database itself.
-- Even a bug in the code cannot store a role of "superadmin", a duration of
-- 99999 minutes or an answer of 7 (Lecture 3 ranges, Lecture 4 integer limits).

PRAGMA foreign_keys = ON;

DROP TABLE IF EXISTS security_log;
DROP TABLE IF EXISTS login_throttle;
DROP TABLE IF EXISTS sessions;
DROP TABLE IF EXISTS files;
DROP TABLE IF EXISTS answers;
DROP TABLE IF EXISTS attempts;
DROP TABLE IF EXISTS questions;
DROP TABLE IF EXISTS exams;
DROP TABLE IF EXISTS enrollments;
DROP TABLE IF EXISTS courses;
DROP TABLE IF EXISTS users;

-- Everyone who can sign in. The role is set by the server, never by a form.
CREATE TABLE users (
    id              INTEGER PRIMARY KEY,
    university_id   TEXT UNIQUE CHECK (university_id IS NULL OR (length(university_id) = 8 AND university_id NOT GLOB '*[^0-9]*')),
    full_name       TEXT NOT NULL CHECK (length(full_name) BETWEEN 2 AND 60),
    email           TEXT NOT NULL UNIQUE CHECK (length(email) <= 80 AND email LIKE '%@rst.edu.eg'),
    password_hash   TEXT NOT NULL,                       -- bcrypt hash, includes its own salt
    role            TEXT NOT NULL CHECK (role IN ('student', 'instructor', 'admin')),
    totp_secret     TEXT,                                -- AES-GCM encrypted, staff only (Lecture 6)
    mfa_enabled     INTEGER NOT NULL DEFAULT 0 CHECK (mfa_enabled IN (0, 1)),
    totp_last_step  INTEGER NOT NULL DEFAULT 0,          -- last accepted code window: blocks replay
    is_active       INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0, 1)),
    last_login_at   TEXT,
    created_at      TEXT NOT NULL DEFAULT (datetime('now'))
);

-- Server-side sessions (Lecture 6). The browser cookie holds only a random
-- token; this table stores its SHA-256, so a stolen copy of the database
-- cannot be replayed as a live session. Logout deletes the row: the session
-- ends on the server, not just in the browser.
CREATE TABLE sessions (
    token_hash      TEXT PRIMARY KEY CHECK (length(token_hash) = 64),
    user_id         INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    stage           TEXT NOT NULL CHECK (stage IN ('mfa', 'mfa_setup', 'full')),
    pending_secret  TEXT,                                -- encrypted, only during 2FA setup
    created_at      TEXT NOT NULL,
    last_seen       TEXT NOT NULL,
    expires_at      TEXT NOT NULL,                       -- absolute limit
    ip              TEXT
);

-- Failed sign-in counter per account, or per unknown name typed in. The
-- lockout behaves the same for real and made-up accounts, so it does not
-- reveal which accounts exist (Lecture 6: brute force, user enumeration).
CREATE TABLE login_throttle (
    key             TEXT PRIMARY KEY CHECK (length(key) <= 100),
    failures        INTEGER NOT NULL DEFAULT 0 CHECK (failures BETWEEN 0 AND 1000),
    locked_until    TEXT
);

CREATE TABLE courses (
    id      INTEGER PRIMARY KEY,
    code    TEXT NOT NULL UNIQUE CHECK (length(code) BETWEEN 3 AND 10),
    title   TEXT NOT NULL CHECK (length(title) BETWEEN 3 AND 80)
);

-- Which students take which course. A student only sees exams of their courses.
CREATE TABLE enrollments (
    student_id  INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    course_id   INTEGER NOT NULL REFERENCES courses(id) ON DELETE CASCADE,
    PRIMARY KEY (student_id, course_id)
);

CREATE TABLE exams (
    id              INTEGER PRIMARY KEY,
    course_id       INTEGER NOT NULL REFERENCES courses(id),
    instructor_id   INTEGER NOT NULL REFERENCES users(id),
    title           TEXT NOT NULL CHECK (length(title) BETWEEN 3 AND 80),
    starts_at       TEXT NOT NULL,                       -- UTC, ISO 8601
    duration_min    INTEGER NOT NULL CHECK (duration_min BETWEEN 5 AND 180),
    status          TEXT NOT NULL DEFAULT 'draft' CHECK (status IN ('draft', 'published', 'results_out')),
    created_at      TEXT NOT NULL DEFAULT (datetime('now'))
);

-- MCQ questions, encrypted at rest (Lecture 6). A copy of the database file
-- shows neither the questions nor the answers:
--   content    = AES-256-GCM of {"body", "options"}, bound to "question:<exam id>"
--   answer_key = AES-256-GCM of the correct option, bound to "answer:<exam id>"
-- Two separate values, so the exam room decrypts the question and never the key.
-- The range checks on the correct option now live in the code (validation) and
-- are re-checked after decryption.
CREATE TABLE questions (
    id              INTEGER PRIMARY KEY,
    exam_id         INTEGER NOT NULL REFERENCES exams(id) ON DELETE CASCADE,
    position        INTEGER NOT NULL CHECK (position BETWEEN 1 AND 100),
    content         TEXT NOT NULL CHECK (content LIKE 'v%:%'),
    answer_key      TEXT NOT NULL CHECK (answer_key LIKE 'v%:%'),
    marks           INTEGER NOT NULL DEFAULT 1 CHECK (marks BETWEEN 1 AND 100),
    UNIQUE (exam_id, position)
);

-- One attempt per student per exam.
CREATE TABLE attempts (
    id              INTEGER PRIMARY KEY,
    exam_id         INTEGER NOT NULL REFERENCES exams(id) ON DELETE CASCADE,
    student_id      INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    started_at      TEXT NOT NULL DEFAULT (datetime('now')),
    submitted_at    TEXT,
    score           INTEGER CHECK (score IS NULL OR score BETWEEN 0 AND 10000),
    receipt_code    TEXT UNIQUE,
    receipt_hash    TEXT,                                -- SHA-256 of the answers
    receipt_sig     TEXT,                                -- HMAC signature (Step 3)
    UNIQUE (exam_id, student_id)
);

CREATE TABLE answers (
    attempt_id      INTEGER NOT NULL REFERENCES attempts(id) ON DELETE CASCADE,
    question_id     INTEGER NOT NULL REFERENCES questions(id) ON DELETE CASCADE,
    chosen_option   INTEGER NOT NULL CHECK (chosen_option BETWEEN 1 AND 4),
    saved_at        TEXT NOT NULL DEFAULT (datetime('now')),
    PRIMARY KEY (attempt_id, question_id)
);

-- Uploaded files (Step 4). The real name on disk is random; the original
-- name is only kept here, after validation.
CREATE TABLE files (
    id              INTEGER PRIMARY KEY,
    owner_id        INTEGER NOT NULL REFERENCES users(id),
    exam_id         INTEGER REFERENCES exams(id) ON DELETE CASCADE,
    kind            TEXT NOT NULL CHECK (kind IN ('exam_attachment', 'answer_sheet')),
    original_name   TEXT NOT NULL CHECK (length(original_name) BETWEEN 1 AND 100),
    stored_name     TEXT NOT NULL UNIQUE,
    size_bytes      INTEGER NOT NULL CHECK (size_bytes BETWEEN 1 AND 5242880),
    sha256          TEXT NOT NULL CHECK (length(sha256) = 64),
    created_at      TEXT NOT NULL DEFAULT (datetime('now'))
);

-- Append-only security events.
CREATE TABLE security_log (
    id          INTEGER PRIMARY KEY,
    created_at  TEXT NOT NULL DEFAULT (datetime('now')),
    event       TEXT NOT NULL CHECK (length(event) <= 60),
    severity    TEXT NOT NULL CHECK (severity IN ('info', 'warning', 'critical')),
    user_id     INTEGER REFERENCES users(id) ON DELETE SET NULL,
    ip          TEXT,
    detail      TEXT CHECK (detail IS NULL OR length(detail) <= 500)
);

CREATE INDEX idx_exams_course ON exams(course_id);
CREATE INDEX idx_attempts_student ON attempts(student_id);
CREATE INDEX idx_log_created ON security_log(created_at);
CREATE INDEX idx_sessions_user ON sessions(user_id);

-- The log only grows: block edits and deletes at the database level too.
CREATE TRIGGER security_log_no_update BEFORE UPDATE ON security_log
BEGIN SELECT RAISE(ABORT, 'security_log is append-only'); END;
CREATE TRIGGER security_log_no_delete BEFORE DELETE ON security_log
BEGIN SELECT RAISE(ABORT, 'security_log is append-only'); END;
