"""Security helpers: passwords, rate limits and upload checks."""
import io
import secrets
import time
import unicodedata
import zipfile

from werkzeug.security import check_password_hash, generate_password_hash

# ---------- passwords (stored only as salted scrypt hashes) ----------
MIN_PASSWORD = 10
COMMON_PASSWORDS = {
    "1234567890", "password123", "password1234", "qwertyuiop", "1q2w3e4r5t", "iloveyou123",
    "admin12345", "welcome123", "abcdefghij", "0123456789", "123456789a", "student123",
}
# Used when an email does not exist, so both cases take the same time.
DUMMY_HASH = generate_password_hash(secrets.token_urlsafe(16))


def hash_password(password):
    return generate_password_hash(password)


def verify_password(stored_hash, password):
    matches = check_password_hash(stored_hash or DUMMY_HASH, password[:128])
    return matches and bool(stored_hash) and len(password) <= 128


def password_problem(password, email=""):
    """Returns an error message, or None when the password is acceptable."""
    if len(password) < MIN_PASSWORD:
        return f"Password must have at least {MIN_PASSWORD} characters."
    if len(password) > 128:
        return "Password is too long."
    low = password.lower()
    name = email.split("@")[0].lower()
    if low in COMMON_PASSWORDS or len(set(low)) < 5 or (len(name) >= 4 and name in low):
        return "This password is too easy to guess. Choose another one."
    return None





# ---------- rate limiting (stored in the database, survives restarts) ----------
def reserve_attempt(db, limits):
    """limits = [(key, max_attempts, window_seconds)].

    Records the attempt *before* it is checked, inside one locked transaction, so
    many parallel requests cannot slip past the limit.
    Returns the new row ids, or None if any limit is already reached.
    """
    now = time.time()
    db.execute("BEGIN IMMEDIATE")
    try:
        db.execute("DELETE FROM attempts WHERE at < ?", (now - 86400,))
        for key, maximum, window in limits:
            count = db.execute("SELECT COUNT(*) FROM attempts WHERE key=? AND at>?",
                               (key, now - window)).fetchone()[0]
            if count >= maximum:
                db.execute("COMMIT")
                return None
        ids = [db.execute("INSERT INTO attempts (key, at) VALUES (?,?)", (key, now)).lastrowid
               for key, _, _ in limits]
        db.execute("COMMIT")
        return ids
    except BaseException:
        db.execute("ROLLBACK")
        raise


def forget_attempts(db, ids):
    db.executemany("DELETE FROM attempts WHERE id=?", [(i,) for i in ids])


# ---------- upload checks ----------
OFFICE_FOLDERS = {"docx": "word/", "pptx": "ppt/", "xlsx": "xl/"}
ALLOWED_EXTENSIONS = ("pdf", "png", "jpg", "jpeg", "txt", "docx", "pptx", "xlsx")


def clean_filename(name):
    """Name shown to users. It is never used as a path on the server."""
    name = name.replace("\\", "/").split("/")[-1]
    # Removes control characters and hidden "right-to-left" tricks. Tamil names stay.
    name = "".join(c for c in name if not unicodedata.category(c).startswith("C")).strip(" .")
    if len(name) > 120:
        stem, dot, ext = name.rpartition(".")
        name = stem[:100] + dot + ext[:10]
    return name


def upload_problem(name, data):
    """Checks the extension AND the actual content of the file."""
    ext = name.rsplit(".", 1)[-1].lower() if "." in name else ""
    if ext not in ALLOWED_EXTENSIONS:
        return "Only these file types are allowed: " + ", ".join(ALLOWED_EXTENSIONS)
    if not data:
        return "The file is empty."
    wrong = f"The file content is not a real .{ext} file."
    if ext == "pdf":
        return None if data.startswith(b"%PDF-") else wrong
    if ext == "png":
        return None if data.startswith(b"\x89PNG\r\n\x1a\n") else wrong
    if ext in ("jpg", "jpeg"):
        return None if data.startswith(b"\xff\xd8\xff") else wrong
    if ext == "txt":
        try:
            data.decode("utf-8")
        except UnicodeDecodeError:
            return wrong
        return wrong if b"\x00" in data else None
    try:
        names = zipfile.ZipFile(io.BytesIO(data)).namelist()  # only lists, never extracts
    except Exception:
        return wrong
    if "[Content_Types].xml" not in names or not any(n.startswith(OFFICE_FOLDERS[ext]) for n in names):
        return wrong
    if any(n.lower().endswith("vbaproject.bin") for n in names):
        return "Files containing macros are not allowed."
    return None
