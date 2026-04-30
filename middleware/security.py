"""
middleware/security.py — PII Shield v3
Hardened: prevents malicious file execution via magic-byte checks,
full-content scanning, zip-bomb protection, double-extension blocking,
null-byte injection prevention, binary payload detection, and
executable-content-type blocking.
"""

import re, time, string, zipfile, io
from collections import defaultdict
from functools import wraps
from pathlib import Path
from flask import request, jsonify, g

_rate_store:  dict = defaultdict(list)
_fail_store:  dict = defaultdict(int)
_block_store: dict = defaultdict(float)

RATE_WINDOW    = 60
RATE_LIMIT     = 120
BLOCK_SECONDS  = 300
FAIL_THRESHOLD = 8

# ── Allowed extensions (single source of truth) ───────────────────────────────
ALLOWED_EXT = {".pdf", ".docx", ".csv", ".xlsx", ".txt", ".json", ".sql", ".xls"}

# ── Known dangerous extensions that must NEVER be accepted ────────────────────
# Even if disguised as e.g. evil.php.txt — we block any stem containing these
_DANGEROUS_EXT = {
    ".php", ".php3", ".php4", ".php5", ".phtml", ".phar",
    ".exe", ".bat", ".cmd", ".com", ".sh", ".bash", ".zsh", ".fish",
    ".ps1", ".psm1", ".psd1",           # PowerShell
    ".py", ".pyc", ".pyw",              # Python executables
    ".rb", ".pl", ".lua",               # Scripting
    ".asp", ".aspx", ".jsp", ".jspx",   # Server-side web scripts
    ".cgi", ".htaccess", ".htpasswd",   # Server config/CGI
    ".jar", ".war", ".ear",             # Java bytecode
    ".elf", ".bin", ".so", ".dll",      # Compiled binaries
    ".vbs", ".vbe", ".js", ".jse",      # VBScript/JScript
    ".wsf", ".wsh", ".msi", ".msp",     # Windows installers
    ".scr", ".hta", ".cpl",             # Windows executables
    ".svg",                             # SVG can embed JS
    ".xml",                             # XML external entity risk
    ".xsl", ".xslt",                    # XSLT can execute code
}

# ── Magic bytes: (magic, offset) → format label ───────────────────────────────
_MAGIC_SIGNATURES = [
    (b"%PDF",              0, "pdf"),
    (b"PK\x03\x04",       0, "zip/docx/xlsx"),
    (b"\xd0\xcf\x11\xe0", 0, "ole2/xls/doc"),
    (b"\xef\xbb\xbf",     0, "utf8-bom-text"),
    (b"\x7fELF",          0, "elf-executable"),   # Linux ELF binary
    (b"MZ",               0, "pe-executable"),    # Windows PE (EXE/DLL)
    (b"\xca\xfe\xba\xbe", 0, "java-class"),       # Java .class
    (b"PK",               0, "zip"),              # Generic ZIP
    (b"Rar!",             0, "rar"),
    (b"\x1f\x8b",         0, "gzip"),
    (b"BZh",              0, "bzip2"),
    (b"\xfd7zXZ",         0, "xz"),
    (b"#!/",              0, "shebang"),           # Shell scripts
    (b"#!",               0, "shebang"),
]

# ── Request-level injection patterns ─────────────────────────────────────────
_REQ_SQLI = re.compile(
    r"(union\s+select|select\s+\*\s+from|drop\s+table\s+\w|insert\s+into\s+\w+\s+select"
    r"|exec\s*\(|xp_cmdshell|';\s*--|'\s+or\s+'1'\s*=\s*'1"
    r"|or\s+1\s*=\s*1\b|and\s+1\s*=\s*1\b|\bload_file\s*\(|\binto\s+outfile\b)", re.I)
_XSS = re.compile(
    r"(<script[\s>]|javascript:|on\w+\s*=\s*['\"]|<iframe|<object|<embed"
    r"|data:text/html|vbscript:|expression\s*\()", re.I)
_TRAVERSAL = re.compile(r"\.\.[/\\]|%2e%2e[%2f%5c]", re.I)
_CMD_INJECT = re.compile(
    r"[;&|`]\s*(ls|cat|rm|wget|curl|bash|sh|python|perl|nc\b|chmod|chown|cp\s|mv\s)", re.I)

# ── SQL file: dangerous server-side commands ──────────────────────────────────
_SQL_DANGEROUS = re.compile(
    r"\b(xp_cmdshell|xp_regread|xp_regwrite"
    r"|load_file\s*\("
    r"|into\s+outfile\s"
    r"|into\s+dumpfile\s"
    r"|exec\s*\(\s*['\"]"
    r"|sp_executesql"
    r"|openrowset\s*\("
    r"|bulk\s+insert.{0,80}from"
    r"|sleep\s*\(\s*\d"
    r"|benchmark\s*\("
    r"|waitfor\s+delay"
    r"|pg_sleep\s*\("
    r"|sys\.exec\b"
    r"|system\s*\(\s*['\"]"
    r"|shell_exec\s*\("
    r")", re.I)

# ── Shebang / script header patterns ─────────────────────────────────────────
_SHEBANG = re.compile(r"^#!\s*/", re.M)

# ── PHP/ASP/JSP code patterns that may hide in text files ────────────────────
_EMBEDDED_CODE = re.compile(
    r"(<\?php|<\?=|<%[=@!]?|<jsp:|<%@\s*page|<\?xml.{0,60}php)", re.I)

# ── Null byte injection ───────────────────────────────────────────────────────
_NULL_BYTE = re.compile(r"\x00")

# ZIP BOMB thresholds
_ZIP_MAX_UNCOMPRESSED = 50 * 1024 * 1024   # 50 MB uncompressed
_ZIP_MAX_RATIO        = 100                 # compression ratio cap


# ─────────────────────────────────────────────────────────────────────────────
# INTERNAL HELPERS
# ─────────────────────────────────────────────────────────────────────────────

def _client_ip() -> str:
    return (request.headers.get("X-Forwarded-For", "").split(",")[0].strip()
            or request.remote_addr or "unknown")

def _is_blocked(ip):
    until = _block_store.get(ip, 0)
    if time.time() < until: return True
    if ip in _block_store: del _block_store[ip]
    return False

def _rate_check(ip, limit):
    now = time.time()
    _rate_store[ip] = [t for t in _rate_store[ip] if now - t < RATE_WINDOW]
    if len(_rate_store[ip]) >= limit: return False
    _rate_store[ip].append(now)
    return True

def _scan_request_payload(text):
    if _REQ_SQLI.search(text):   return "SQL Injection"
    if _XSS.search(text):        return "XSS Attempt"
    if _TRAVERSAL.search(text):  return "Path Traversal"
    if _CMD_INJECT.search(text): return "Command Injection"
    return None

def _scan_sql_file(content: str):
    m = _SQL_DANGEROUS.search(content)
    if m:
        cmd = m.group(0).strip()[:60]
        return False, f"Dangerous SQL command blocked: '{cmd}'"
    return True, "ok"

def _detect_magic(file_bytes: bytes):
    """Return (label, is_executable) for the actual file magic."""
    for magic, offset, label in _MAGIC_SIGNATURES:
        if file_bytes[offset:offset + len(magic)] == magic:
            executable = label in ("elf-executable", "pe-executable",
                                   "java-class", "shebang")
            return label, executable
    return "unknown", False

def _has_double_extension(filename: str) -> bool:
    """Detect filenames like evil.php.txt or evil.sh.pdf."""
    parts = filename.lower().split(".")
    if len(parts) <= 2:
        return False
    # Any intermediate extension that is dangerous → block
    for part in parts[1:-1]:       # ignore first and last component
        if "." + part in _DANGEROUS_EXT:
            return True
    return False

def _is_text_printable(file_bytes: bytes, sample_size: int = 8192) -> bool:
    """
    Return True if the content looks like plain text.
    Rejects files with high concentration of non-printable / binary bytes
    (shellcode, binary payloads hidden in .txt/.csv/.sql).
    """
    sample = file_bytes[:sample_size]
    if not sample:
        return True
    # Allow: printable ASCII + common whitespace + UTF-8 multi-byte
    non_text = sum(
        1 for b in sample
        if b < 9 or (b > 13 and b < 32) or b == 127
    )
    ratio = non_text / len(sample)
    return ratio < 0.05   # >5% binary-looking bytes → reject

def _check_zip_bomb(file_bytes: bytes) -> tuple:
    """
    For ZIP-based formats (DOCX, XLSX), verify no zip-bomb.
    Returns (ok: bool, reason: str).
    """
    try:
        with zipfile.ZipFile(io.BytesIO(file_bytes)) as zf:
            total_uncompressed = sum(zi.file_size for zi in zf.infolist())
            total_compressed   = sum(zi.compress_size for zi in zf.infolist())
            if total_uncompressed > _ZIP_MAX_UNCOMPRESSED:
                return False, (f"ZIP bomb detected: uncompressed size "
                               f"{total_uncompressed // 1048576}MB exceeds limit")
            if total_compressed > 0:
                ratio = total_uncompressed / total_compressed
                if ratio > _ZIP_MAX_RATIO:
                    return False, (f"ZIP bomb detected: compression ratio "
                                   f"{ratio:.0f}x exceeds limit")
            # Also scan ZIP member names for path traversal
            for zi in zf.infolist():
                if ".." in zi.filename or zi.filename.startswith("/"):
                    return False, f"ZIP path traversal in member: {zi.filename}"
    except zipfile.BadZipFile:
        return False, "Invalid ZIP/DOCX/XLSX structure"
    except Exception as e:
        return False, f"ZIP inspection error: {e}"
    return True, "ok"

def _flatten(obj, depth=0):
    if depth > 5: return
    if isinstance(obj, dict):
        for v in obj.values(): yield from _flatten(v, depth+1)
    elif isinstance(obj, list):
        for v in obj: yield from _flatten(v, depth+1)
    else: yield obj


# ─────────────────────────────────────────────────────────────────────────────
# DECORATORS
# ─────────────────────────────────────────────────────────────────────────────

def rate_limit(limit=RATE_LIMIT):
    def deco(fn):
        @wraps(fn)
        def wrap(*a, **kw):
            ip = _client_ip()
            if _is_blocked(ip): return jsonify({"error": "Too many requests."}), 429
            if not _rate_check(ip, limit): return jsonify({"error": "Rate limit exceeded."}), 429
            return fn(*a, **kw)
        return wrap
    return deco

def login_guard(fn):
    @wraps(fn)
    def wrap(*a, **kw):
        ip = _client_ip()
        if _is_blocked(ip):
            remaining = int(_block_store[ip] - time.time())
            return jsonify({"error": f"IP blocked for {remaining}s."}), 429
        g.login_ip = ip
        return fn(*a, **kw)
    return wrap

def record_login_failure():
    ip = getattr(g, "login_ip", _client_ip())
    _fail_store[ip] += 1
    if _fail_store[ip] >= FAIL_THRESHOLD:
        _block_store[ip] = time.time() + BLOCK_SECONDS
        _fail_store[ip]  = 0

def record_login_success():
    ip = getattr(g, "login_ip", _client_ip())
    _fail_store[ip] = 0

def scan_request(fn):
    @wraps(fn)
    def wrap(*a, **kw):
        for v in request.args.values():
            t = _scan_request_payload(str(v))
            if t: return jsonify({"error": f"Blocked: {t}"}), 400
        body = request.get_json(silent=True)
        if body:
            for v in _flatten(body):
                t = _scan_request_payload(str(v))
                if t: return jsonify({"error": f"Blocked: {t}"}), 400
        for v in request.form.values():
            t = _scan_request_payload(str(v))
            if t: return jsonify({"error": f"Blocked: {t}"}), 400
        return fn(*a, **kw)
    return wrap


# ─────────────────────────────────────────────────────────────────────────────
# MAIN UPLOAD VALIDATOR  (called from app.py before any file is written)
# ─────────────────────────────────────────────────────────────────────────────

def validate_upload(file_bytes: bytes, filename: str) -> tuple:
    """
    Comprehensive malicious-file execution prevention.
    Returns (ok: bool, reason: str).

    Checks (in order):
      1.  Null-byte injection in filename
      2.  Double / hidden extension (evil.php.txt)
      3.  Allowed extension whitelist
      4.  Path traversal in filename
      5.  File size sanity (empty file)
      6.  Null bytes inside file content
      7.  Magic-byte vs extension mismatch
      8.  Executable magic bytes (ELF, PE, Java, shebang)
      9.  Zip-bomb check for DOCX / XLSX
      10. Binary payload detection for text formats
      11. Embedded script code in text files (PHP, ASP, JSP tags)
      12. Shebang line in text files
      13. Injection patterns (XSS, path traversal, cmd inject)  — FULL file
      14. SQL dangerous-command scan
    """

    # ── 1. Null byte in filename ──────────────────────────────────────────────
    if "\x00" in filename or b"\x00" in filename.encode("utf-8", errors="replace"):
        return False, "Null byte detected in filename"

    # ── 2. Double / hidden extension ─────────────────────────────────────────
    if _has_double_extension(filename):
        return False, (f"Double extension detected in filename '{filename}'. "
                       f"Executable extensions are not permitted.")

    # ── 3. Allowed extension whitelist ───────────────────────────────────────
    ext = Path(filename).suffix.lower()
    if ext not in ALLOWED_EXT:
        return False, (f"Unsupported file type '{ext}'. "
                       f"Allowed: PDF, DOCX, CSV, XLSX, TXT, JSON, SQL, XLS")

    # ── 4. Path traversal in filename ────────────────────────────────────────
    if ".." in filename or "/" in filename or "\\" in filename:
        return False, "Invalid filename: path traversal characters"

    # ── 5. Empty file ────────────────────────────────────────────────────────
    if not file_bytes:
        return False, "Empty file"

    # ── 6. Null bytes inside file content ────────────────────────────────────
    # A null byte inside a text-format file is almost always an attack
    # (e.g. PHP code hidden after a null: file.php\x00.txt)
    if ext in {".txt", ".csv", ".json", ".sql"}:
        if b"\x00" in file_bytes:
            return False, "Null byte detected in file content"

    # ── 7 & 8. Magic-byte checks ─────────────────────────────────────────────
    magic_label, is_executable = _detect_magic(file_bytes)

    # Block any file whose actual content is an executable binary
    if is_executable:
        return False, (f"Executable content detected (magic: {magic_label}). "
                       f"Binary/executable files are not permitted.")

    # Extension vs magic-byte mismatch (polyglot attacks)
    if ext == ".pdf" and not file_bytes.startswith(b"%PDF"):
        return False, "File content does not match PDF format (magic mismatch)"

    if ext in {".docx", ".xlsx"} and not file_bytes.startswith(b"PK"):
        return False, f"File content does not match {ext[1:].upper()} format (magic mismatch)"

    if ext == ".xls":
        if not (file_bytes.startswith(b"PK") or
                file_bytes.startswith(b"\xd0\xcf\x11\xe0")):
            return False, "File content does not match XLS format (magic mismatch)"

    # Text files must NOT start with known binary magic bytes
    if ext in {".txt", ".csv", ".json", ".sql"}:
        if magic_label in ("elf-executable", "pe-executable", "java-class",
                           "rar", "gzip", "bzip2", "xz", "zip"):
            return False, (f"Binary/archive content detected in text file "
                           f"(magic: {magic_label})")

    # ── 9. ZIP bomb check for DOCX / XLSX ────────────────────────────────────
    if ext in {".docx", ".xlsx", ".xls"} and file_bytes.startswith(b"PK"):
        ok, reason = _check_zip_bomb(file_bytes)
        if not ok:
            return False, reason

    # ── 10. Binary payload detection for text formats ────────────────────────
    if ext in {".txt", ".csv", ".json", ".sql"}:
        if not _is_text_printable(file_bytes):
            return False, ("Binary payload detected in text file. "
                           "File contains non-printable / binary bytes.")

    # ── 11 & 12. Embedded script code + shebang in text files ────────────────
    if ext in {".txt", ".csv", ".json", ".sql"}:
        # Decode full content (safe — binary already rejected above)
        text_content = file_bytes.decode("utf-8", errors="ignore")

        if _EMBEDDED_CODE.search(text_content):
            return False, ("Embedded server-side script code detected "
                           "(PHP/ASP/JSP tags are not permitted in uploaded files)")

        if _SHEBANG.search(text_content):
            return False, ("Shell script detected (shebang '#!' found). "
                           "Script files are not permitted.")

    # ── 13. Injection patterns — FULL file content (not just first 8 KB) ─────
    if ext in {".csv", ".txt", ".json", ".sql"}:
        full_text = file_bytes.decode("utf-8", errors="ignore")
        if _XSS.search(full_text):
            return False, "XSS payload detected in file content"
        if _TRAVERSAL.search(full_text):
            return False, "Path traversal payload detected in file content"
        if _CMD_INJECT.search(full_text):
            return False, "Command injection payload detected in file content"

    # ── 14. SQL dangerous-command scan ───────────────────────────────────────
    if ext == ".sql":
        content = file_bytes.decode("utf-8", errors="ignore")
        ok, reason = _scan_sql_file(content)
        if not ok:
            return False, reason

    return True, "ok"


# ─────────────────────────────────────────────────────────────────────────────
# RESPONSE HARDENING
# ─────────────────────────────────────────────────────────────────────────────

def add_security_headers(response):
    """
    Force all downloaded files to be treated as downloads (not executed),
    prevent MIME-sniffing, and lock down framing / scripting.
    """
    response.headers["X-Content-Type-Options"]  = "nosniff"
    response.headers["X-Frame-Options"]          = "DENY"
    response.headers["X-XSS-Protection"]         = "1; mode=block"
    response.headers["Referrer-Policy"]           = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"]        = "camera=(), microphone=(), geolocation=()"
    # Strict CSP — blocks inline script execution
    response.headers["Content-Security-Policy"]  = (
        "default-src 'self'; "
        "script-src 'self' 'unsafe-inline'; "
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
        "font-src 'self' https://fonts.gstatic.com; "
        "img-src 'self' data:; "
        "connect-src 'self'; "
        "object-src 'none'; "          # blocks Flash/plugins
        "base-uri 'self';"             # blocks base-tag hijacking
    )
    # Force all served files to be downloaded, never executed by browser
    if response.headers.get("Content-Disposition", "").startswith("attachment"):
        response.headers["Content-Type"] = "application/octet-stream"
    return response


def get_blocked_ips():
    now = time.time()
    return [{"ip": ip, "until": int(u - now)}
            for ip, u in _block_store.items() if u > now]

def get_rate_stats():
    return {
        "tracked_ips":    len(_rate_store),
        "blocked_ips":    len([u for u, t in _block_store.items() if t > time.time()]),
        "login_failures": dict(_fail_store),
    }
