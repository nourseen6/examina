"""Secure file upload and download (Step 4, Lectures 7 and 9).

The life of an uploaded PDF:
1. The name the user chose is only a label. It is checked (allow list, .pdf)
   and kept in the database for display. It never becomes a path.
2. The bytes are streamed into a private temporary file made by mkstemp
   (random name, mode 0600), with a hard size cap counted while reading.
3. The SAME open file is checked: magic bytes "%PDF-", an end marker, and no
   active content (/JavaScript, /Launch, embedded files...). Because we check
   the file we hold open, nobody can swap it between the check and the use
   (Lecture 7: TOCTOU).
4. One atomic os.replace() moves it to a random name (32 hex chars + .pdf) in
   instance/uploads/, outside the web folder, so it can never be served or run
   as a page.
5. Its SHA-256 is stored. Every download recomputes it; a mismatch means the
   file was changed on disk, and the download is refused and logged (Lecture 9).

Download: the resolved path must stay inside the upload folder, the stored
name must match the random-name pattern, and the file is always sent as an
attachment with nosniff and a sandbox CSP, so the browser never runs it.
"""
import hashlib
import io
import os
import re
import secrets
import tempfile
from pathlib import Path

from flask import current_app, send_file

from .db import execute, get_db, query
from .security_log import log_event
from .validation import ValidationError, clean_text

STORED_NAME_RE = re.compile(r"^[0-9a-f]{32}\.pdf$")
DISPLAY_NAME_RE = re.compile(r"^[A-Za-z0-9ء-ي][A-Za-z0-9ء-ي ._()-]{0,95}\.pdf$", re.IGNORECASE)
CHUNK = 64 * 1024
# Active content a PDF reader may execute. An exam handout needs none of it.
ACTIVE_CONTENT = (b"/JavaScript", b"/JS", b"/Launch", b"/EmbeddedFile", b"/RichMedia", b"/XFA", b"/SubmitForm")


class UploadError(ValidationError):
    pass


def upload_dir() -> Path:
    path = Path(current_app.config["UPLOAD_DIR"])
    (path / "tmp").mkdir(parents=True, exist_ok=True, mode=0o700)
    return path


def display_name(raw) -> str:
    """Keep only the last path part, then allow-list it. '../../x.pdf' -> 'x.pdf'."""
    name = clean_text(raw or "", 200)
    name = name.replace("\\", "/").rsplit("/", 1)[-1].strip()
    if not DISPLAY_NAME_RE.match(name):
        raise UploadError("Choose a .pdf file whose name uses letters, digits, spaces and . _ ( ) - only.")
    return name


def _check_pdf(fh) -> None:
    fh.seek(0)
    if fh.read(5) != b"%PDF-":
        raise UploadError("That file is not a PDF.")
    fh.seek(0)
    data = fh.read()
    if b"%%EOF" not in data[-2048:]:
        raise UploadError("That PDF is incomplete or damaged.")
    # PDF names may hide letters as #xx hex (/J#61vaScript = /JavaScript): decode them first.
    # Limits: this is a byte scan. Compressed object streams could still hide a name, so the
    # second wall is the download side: always an attachment, nosniff, sandbox CSP.
    data = re.sub(rb"#([0-9A-Fa-f]{2})", lambda m: bytes([int(m.group(1), 16)]), data)
    for marker in ACTIVE_CONTENT:
        # A name like /JS must be followed by a delimiter, so /JSON or /JSmith do not count.
        if re.search(re.escape(marker) + rb"(?![A-Za-z0-9])", data):
            raise UploadError("PDFs with scripts, actions or embedded files are not accepted.")


def save_upload(file_storage, kind: str, owner_id: int, exam_id: int) -> int:
    """Validate and store one PDF. Returns the new file id. Raises UploadError."""
    if file_storage is None or not file_storage.filename:
        raise UploadError("Choose a file to upload.")
    original = display_name(file_storage.filename)
    limit = current_app.config["MAX_UPLOAD_BYTES"]
    folder = upload_dir()
    fd, tmp_path = tempfile.mkstemp(prefix="up-", suffix=".part", dir=folder / "tmp")   # 0600, random name
    try:
        digest, size = hashlib.sha256(), 0
        with os.fdopen(fd, "w+b") as fh:
            while True:
                chunk = file_storage.stream.read(CHUNK)
                if not chunk:
                    break
                size += len(chunk)
                if size > limit:                       # counted while reading: never trust Content-Length
                    raise UploadError(f"The file is larger than {limit // (1024 * 1024)} MB.")
                digest.update(chunk)
                fh.write(chunk)
            if size == 0:
                raise UploadError("The file is empty.")
            _check_pdf(fh)                             # the same open file we wrote: no swap possible
            fh.flush()
            os.fsync(fh.fileno())
        stored = secrets.token_hex(16) + ".pdf"
        final = folder / stored
        os.replace(tmp_path, final)                    # one atomic step into place
        os.chmod(final, 0o600)
    except BaseException:
        if os.path.exists(tmp_path):
            os.remove(tmp_path)                        # never leave half-checked files behind
        raise
    # One file per (owner, exam, kind): a new upload replaces the old one.
    old = query("SELECT id, stored_name FROM files WHERE owner_id = ? AND exam_id = ? AND kind = ?",
                (owner_id, exam_id, kind), one=True)
    file_id = execute("INSERT INTO files (owner_id, exam_id, kind, original_name, stored_name, size_bytes, sha256) "
                      "VALUES (?, ?, ?, ?, ?, ?, ?)", (owner_id, exam_id, kind, original, stored, size, digest.hexdigest()))
    if old:
        _remove(old)
    log_event("file_uploaded", "info", f"{kind} file {file_id} for exam {exam_id}, {size} bytes")
    return file_id


def _remove(row) -> None:
    execute("DELETE FROM files WHERE id = ?", (row["id"],))
    path = _safe_path(row["stored_name"])
    if path is not None and path.exists():
        path.unlink()


def _safe_path(stored_name: str) -> Path | None:
    """Lecture 7: the name must be one we generated, and the real path must stay in the folder."""
    if not STORED_NAME_RE.match(stored_name or ""):
        return None
    base = upload_dir().resolve()
    path = (base / stored_name).resolve()
    return path if path.is_relative_to(base) and path.parent == base else None


def file_for_exam(exam_id: int, kind: str, owner_id: int | None = None):
    if owner_id is None:
        return query("SELECT * FROM files WHERE exam_id = ? AND kind = ? ORDER BY id DESC", (exam_id, kind), one=True)
    return query("SELECT * FROM files WHERE exam_id = ? AND kind = ? AND owner_id = ?", (exam_id, kind, owner_id), one=True)


def send(row):
    """Send a stored file after the path and integrity checks. Returns None if it must not be sent."""
    path = _safe_path(row["stored_name"])
    if path is None or not path.is_file():
        log_event("file_path_rejected", "critical", f"file {row['id']} has an unsafe stored name")
        return None
    data = path.read_bytes()
    if len(data) != row["size_bytes"] or hashlib.sha256(data).hexdigest() != row["sha256"]:
        log_event("file_integrity_failed", "critical", f"file {row['id']} changed on disk since upload")
        return None
    response = send_file(io.BytesIO(data), mimetype="application/pdf", as_attachment=True,
                         download_name=row["original_name"], max_age=0)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Content-Security-Policy"] = "sandbox; default-src 'none'"
    response.headers["Cache-Control"] = "no-store"
    return response
