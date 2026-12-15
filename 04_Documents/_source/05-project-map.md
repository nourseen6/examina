# eXamina Project Map

One card per feature. Study the cards for your lectures before the discussion.
Each card answers four questions: what it does, why we built it, how the data
flows, and how to show it to the doctor.

---

## The big picture

```
Browser (pages)  ──HTTPS──▶  Flask server (examina/)  ──? params──▶  SQLite (instance/examina.db)
     ▲                              │
     └──── HTML page or JSON ◀──────┘──▶ server log file (instance/logs/app.log)
                                    └──▶ security_log table
```

All code paths below are inside `01_Source_Code/`, except `02_Database/schema.sql`.

| Folder or file | What lives there |
|---|---|
| `run.py` | Starts the server on https://localhost:8443 |
| `examina/__init__.py` | `create_app()`: builds the app and connects all parts |
| `examina/config.py` | Settings: secret key, upload limit, cookie flags |
| `examina/db.py` | Opens and closes the database, runs queries safely |
| `examina/errors.py` | Safe error pages |
| `examina/security_log.py` | Writes security events |
| `examina/certs.py` | Creates the local HTTPS certificate |
| `examina/seed.py` | Fictional demo data |
| `examina/routes/` | The pages (one file per area) |
| `examina/templates/` | The HTML pages (Jinja2) |
| `examina/static/` | CSS, JavaScript and images |
| `02_Database/schema.sql` | All tables and their rules |
| `instance/` | Secrets, database, logs and certificate. **Never in git.** |
| `tests/` | Automatic tests |

---

## Step 1 cards

### Card 1.1: The database and its second wall
**Lectures:** 3 and 4 (defense in depth)

**What it does:** stores users, courses, exams, questions, attempts, answers, files and security events in 9 tables.

**Why:** the server checks every input first. But if a bug ever lets bad data through, the database refuses it too. Two walls instead of one.

**How the data flows:** server → `db.execute(sql, params)` → SQLite checks the rules → saved, or refused with an error.

**Rules inside the tables (examples):**
- `role` must be `student`, `instructor` or `admin`. Nothing else.
- `duration_min` must be between 5 and 180.
- `correct_option` and `chosen_option` must be between 1 and 4.
- `university_id` must be exactly 8 digits.
- `email` must end with `@rst.edu.eg`.

**Show it:** open the database and try `UPDATE users SET role='superadmin'`. SQLite refuses it.

**Test:** `test_TL4_01_database_rejects_out_of_range_values`.

### Card 1.2: Safe queries and connections
**Lectures:** 8 (SQL injection) and 9 (releasing resources)

**What it does:** every query goes through `db.query()` or `db.execute()` with `?` placeholders.

**Why:** with `?`, the database treats user input as data only. It can never become part of the SQL command, so SQL injection is impossible.

**How the data flows:** one connection opens at the start of a request and is closed at the end, even if an error happens (`teardown_appcontext`). A 5-second timeout stops a locked database from hanging the server.

**Show it:** open `examina/db.py`. There is no string concatenation in SQL anywhere.

### Card 1.3: Safe error pages
**Lecture:** 3 (secure exception handling, fail-safe design)

**What it does:** if anything goes wrong, the user sees a short message and a reference code like `4F2A9C`.

**Why:** a stack trace tells an attacker our file names, libraries and SQL. That helps them attack. So the details stay on the server only.

**How the data flows:**
1. An error happens.
2. `errors.py` creates a random reference code.
3. The full error goes to `instance/logs/app.log`, together with the code.
4. A `server_error` event goes to the security log.
5. The user sees only the message and the code.

**Show it:** visit a broken URL to see the clean 404. In the tests, a forced crash shows the reference page, and the same code appears in the log file with the full error.

**Tests:** `test_TL3_01`, `test_TL3_02`, `test_TL3_03`.

### Card 1.4: The security log
**Lectures:** 1 (accountability), 9 (monitoring)

**What it does:** writes important events to the `security_log` table: event, severity, user, IP and time.

**Why:** if something bad happens, we can see who did what and when.

**What makes it trustworthy:** the log is **append-only**. Two database triggers block any edit or delete, so an attacker cannot hide their tracks by changing it.

**Events so far:** errors 400, 403, 413 and 429, server crashes, and the seed. Login events come in Step 2.

**Show it:** try `DELETE FROM security_log` in the database. It is refused.

**Test:** `test_TL9_02_security_log_is_append_only`.

### Card 1.5: Secrets and passwords
**Lecture:** 6 (hashing, salting, key management)

**What it does:**
- The secret key is generated randomly (`secrets.token_hex(32)`) on first run and saved in `instance/secret_key`, which is never committed.
- Demo passwords are stored as bcrypt hashes, each with its own salt.

**Why:** a key in the code would be visible to anyone who sees the code. A plain password in the database would be stolen with the database.

**Show it:** open the `users` table. Every `password_hash` is different, even though all demo users have the same password.

**Tests:** `test_TL6_01`, `test_TL6_02`.

### Card 1.6: HTTPS on localhost
**Lecture:** 6 (HTTPS and secure cookies)

**What it does:** on first run, `certs.py` creates a certificate for `localhost`, and the server only speaks HTTPS on port 8443. Session cookies are set to `Secure`, `HttpOnly` and `SameSite=Lax`.

**Why:** without HTTPS, anyone on the same Wi-Fi could read passwords and answers on their way to the server.

**Note:** the browser warns "not secure" because we signed the certificate ourselves. That is normal on localhost. A real deployment uses a certificate from a trusted authority.

**Tests:** `test_TL6_03`, `test_TL6_04`.

### Card 1.7: Request size limit
**Lecture:** 9 (resource limits, DoS)

**What it does:** any request larger than 5 MB is refused with error 413 before it is read, and the attempt is logged.

**Why:** without a limit, someone could send a huge request and fill the server's memory.

**Test:** `test_TL9_01_oversized_request_is_refused`.
