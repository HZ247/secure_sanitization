"""
core/database.py — MySQL database layer for PII Shield v3
==========================================================
Features:
  - MySQL connection with connection pooling
  - User management with bcrypt-hashed passwords
  - Per-user file metadata stored in DB
  - Admin is singular (role='admin'), users are multiple
  - Falls back to SQLite if MySQL not available (dev mode)
"""

import os, json, sqlite3
from datetime import datetime
from pathlib import Path
from typing import Optional, List, Dict, Tuple

from werkzeug.security import generate_password_hash, check_password_hash

# ── Encryption (Fernet symmetric) ─────────────────────────────────────────────
try:
    from cryptography.fernet import Fernet
    _FERNET_AVAILABLE = True
except ImportError:
    _FERNET_AVAILABLE = False

def _get_fernet():
    """Return Fernet instance using DB_ENCRYPT_KEY env var, or generate one."""
    if not _FERNET_AVAILABLE:
        return None
    key = os.environ.get("DB_ENCRYPT_KEY", "")
    if not key:
        # Auto-generate and print key on first run (admin should save this)
        key = Fernet.generate_key().decode()
        print(f"[ENCRYPT] Auto-generated key (save in DB_ENCRYPT_KEY): {key}")
        os.environ["DB_ENCRYPT_KEY"] = key
    try:
        return Fernet(key.encode() if isinstance(key, str) else key)
    except Exception:
        k2 = Fernet.generate_key()
        os.environ["DB_ENCRYPT_KEY"] = k2.decode()
        return Fernet(k2)

def encrypt_data(data: bytes) -> bytes:
    """Encrypt bytes using Fernet. Returns encrypted bytes."""
    f = _get_fernet()
    if f is None:
        return data
    return f.encrypt(data)

def decrypt_data(data: bytes) -> bytes:
    """Decrypt bytes using Fernet. Returns original bytes."""
    f = _get_fernet()
    if f is None:
        return data
    try:
        return f.decrypt(data)
    except Exception:
        return data  # Return as-is if decryption fails (e.g. unencrypted old data)

def encrypt_str(s: str) -> str:
    """Encrypt a string, return base64 encoded encrypted string."""
    import base64
    if not s:
        return s
    return base64.b64encode(encrypt_data(s.encode())).decode()

def decrypt_str(s: str) -> str:
    """Decrypt a base64-encoded encrypted string."""
    import base64
    if not s:
        return s
    try:
        raw = base64.b64decode(s.encode())
        return decrypt_data(raw).decode()
    except Exception:
        return s  # Return as-is if not encrypted


# ── Try MySQL, fallback to SQLite ──────────────────────────────────────────────
try:
    import mysql.connector
    from mysql.connector import pooling
    _MYSQL_AVAILABLE = True
except ImportError:
    _MYSQL_AVAILABLE = False

BASE_DIR  = Path(__file__).parent.parent
SQLITE_DB = BASE_DIR / "data" / "piishield.db"

# ── MySQL config from environment ─────────────────────────────────────────────
MYSQL_CFG = {
    "host":     os.environ.get("DB_HOST",     "localhost"),
    "port":     int(os.environ.get("DB_PORT", "3306")),
    "user":     os.environ.get("DB_USER",     "piishield"),
    "password": os.environ.get("DB_PASSWORD", "piishield123"),
    "database": os.environ.get("DB_NAME",     "piishield"),
    "charset":  "utf8mb4",
}

_pool = None


def _get_mysql_pool():
    global _pool
    if _pool is None and _MYSQL_AVAILABLE:
        try:
            _pool = pooling.MySQLConnectionPool(
                pool_name="piishield_pool",
                pool_size=5,
                **MYSQL_CFG
            )
        except Exception as e:
            print(f"[DB] MySQL connection failed: {e}. Using SQLite fallback.")
    return _pool


# ══════════════════════════════════════════════════════════════════════════════
class Database:
    """Unified DB class — uses MySQL if available, else SQLite."""

    def __init__(self):
        self._use_mysql = False
        pool = _get_mysql_pool()
        if pool:
            try:
                conn = pool.get_connection()
                conn.close()
                self._use_mysql = True
                print("[DB] Using MySQL")
            except Exception:
                pass
        if not self._use_mysql:
            print("[DB] Using SQLite fallback")
        self._init_schema()

    # ── Connection context ─────────────────────────────────────────────────────
    def _conn(self):
        if self._use_mysql:
            return _get_mysql_pool().get_connection()
        conn = sqlite3.connect(str(SQLITE_DB))
        conn.row_factory = sqlite3.Row
        return conn

    def _ph(self) -> str:
        """Parameter placeholder — %s for MySQL, ? for SQLite."""
        return "%s" if self._use_mysql else "?"

    # ── Schema init ────────────────────────────────────────────────────────────
    def _init_schema(self):
        ph = self._ph()
        if self._use_mysql:
            auto = "AUTO_INCREMENT"
            text = "TEXT"
            ts   = "DATETIME DEFAULT CURRENT_TIMESTAMP"
        else:
            auto = "AUTOINCREMENT"
            text = "TEXT"
            ts   = "TIMESTAMP DEFAULT CURRENT_TIMESTAMP"

        users_sql = f"""
        CREATE TABLE IF NOT EXISTS users (
            id          INTEGER PRIMARY KEY {auto},
            username    VARCHAR(64)  UNIQUE NOT NULL,
            email       VARCHAR(128) UNIQUE NOT NULL,
            password_hash VARCHAR(256) NOT NULL,
            role        VARCHAR(16)  NOT NULL DEFAULT 'user',
            is_active   BOOLEAN      NOT NULL DEFAULT 1,
            created_at  {ts},
            last_login  DATETIME
        )"""

        files_sql = f"""
        CREATE TABLE IF NOT EXISTS file_meta (
            id           INTEGER PRIMARY KEY {auto},
            owner        VARCHAR(64)  NOT NULL,
            original     VARCHAR(256) NOT NULL,
            sanitized    VARCHAR(256),
            size_bytes   INTEGER      DEFAULT 0,
            pii_count    INTEGER      DEFAULT 0,
            pii_summary  {text},
            risk_score   INTEGER      DEFAULT 0,
            vt_status    VARCHAR(32)  DEFAULT 'pending',
            vt_detail    {text},
            upload_ts    VARCHAR(32),
            upload_dt    DATETIME,
            UNIQUE(owner, original)
        )"""

        blobs_sql = f"""
        CREATE TABLE IF NOT EXISTS file_blobs (
            id           INTEGER PRIMARY KEY {auto},
            owner        VARCHAR(64)  NOT NULL,
            filename     VARCHAR(256) NOT NULL,
            file_type    VARCHAR(16),
            file_data    LONGBLOB,
            encrypted    BOOLEAN DEFAULT 1,
            upload_dt    DATETIME,
            UNIQUE(owner, filename)
        )"""

        scans_sql = f"""
        CREATE TABLE IF NOT EXISTS vt_scans (
            id          INTEGER PRIMARY KEY {auto},
            file_hash   VARCHAR(64) UNIQUE NOT NULL,
            filename    VARCHAR(256),
            vt_status   VARCHAR(32),
            vt_detail   {text},
            scanned_at  {ts}
        )"""

        conn = self._conn()
        try:
            cur = conn.cursor()
            cur.execute(users_sql)
            cur.execute(files_sql)
            cur.execute(scans_sql)
            cur.execute(blobs_sql)
            conn.commit()
            # Seed default admin if not exists
            self._seed_admin(conn)
        finally:
            conn.close()

    def _seed_admin(self, conn):
        ph = self._ph()
        cur = conn.cursor()
        cur.execute(f"SELECT id FROM users WHERE username={ph}", ("admin",))
        if not cur.fetchone():
            cur.execute(
                f"INSERT INTO users (username, email, password_hash, role) VALUES ({ph},{ph},{ph},{ph})",
                ("admin", "admin@piishield.local",
                 generate_password_hash("admin123"), "admin")
            )
            conn.commit()
            print("[DB] Default admin created: admin / admin123")

    # ── User operations ────────────────────────────────────────────────────────

    def get_user(self, username: str) -> Optional[Dict]:
        ph = self._ph()
        conn = self._conn()
        try:
            cur = conn.cursor()
            cur.execute(
                f"SELECT * FROM users WHERE username={ph} AND is_active=1",
                (username,))
            row = cur.fetchone()
            if not row:
                return None
            return dict(zip([d[0] for d in cur.description], row)) \
                if self._use_mysql else dict(row)
        finally:
            conn.close()

    def get_user_by_email(self, email: str) -> Optional[Dict]:
        ph = self._ph()
        conn = self._conn()
        try:
            cur = conn.cursor()
            cur.execute(f"SELECT * FROM users WHERE email={ph}", (email,))
            row = cur.fetchone()
            if not row:
                return None
            return dict(zip([d[0] for d in cur.description], row)) \
                if self._use_mysql else dict(row)
        finally:
            conn.close()

    def create_user(self, username: str, email: str,
                    password: str) -> Tuple[bool, str]:
        """Create new user. Returns (success, message)."""
        ph = self._ph()
        conn = self._conn()
        try:
            cur = conn.cursor()
            # Check uniqueness
            cur.execute(
                f"SELECT id FROM users WHERE username={ph} OR email={ph}",
                (username, email))
            if cur.fetchone():
                return False, "Username or email already taken"
            # Enforce: only one admin allowed
            # Users always register as 'user' role
            cur.execute(
                f"INSERT INTO users (username, email, password_hash, role) "
                f"VALUES ({ph},{ph},{ph},{ph})",
                (username, email, generate_password_hash(password), "user")
            )
            conn.commit()
            return True, "Account created successfully"
        except Exception as e:
            return False, str(e)
        finally:
            conn.close()

    def verify_password(self, username: str, password: str) -> Optional[Dict]:
        """Verify credentials. Returns user dict or None."""
        user = self.get_user(username)
        if not user:
            return None
        if not check_password_hash(user["password_hash"], password):
            return None
        return user

    def update_last_login(self, username: str):
        ph = self._ph()
        conn = self._conn()
        try:
            cur = conn.cursor()
            cur.execute(
                f"UPDATE users SET last_login={ph} WHERE username={ph}",
                (datetime.now().strftime("%Y-%m-%d %H:%M:%S"), username))
            conn.commit()
        finally:
            conn.close()

    def list_users(self) -> List[Dict]:
        conn = self._conn()
        try:
            cur = conn.cursor()
            cur.execute("SELECT id, username, email, role, is_active, created_at, last_login FROM users ORDER BY created_at DESC")
            rows = cur.fetchall()
            cols = [d[0] for d in cur.description]
            return [dict(zip(cols, row)) for row in rows]
        finally:
            conn.close()

    def set_user_active(self, username: str, active: bool):
        ph = self._ph()
        conn = self._conn()
        try:
            cur = conn.cursor()
            cur.execute(
                f"UPDATE users SET is_active={ph} WHERE username={ph}",
                (1 if active else 0, username))
            conn.commit()
        finally:
            conn.close()

    # ── File metadata operations ───────────────────────────────────────────────

    def register_upload(self, owner: str, original: str, sanitized: str,
                        size_bytes: int, pii_count: int,
                        pii_summary: dict, risk_score: float,
                        vt_status: str = "pending",
                        vt_detail: str = "") -> bool:
        ph = self._ph()
        conn = self._conn()
        ts   = datetime.now().strftime("%d %b %Y")
        dt   = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        risk = int(round(risk_score * 100)) if isinstance(risk_score, float) and risk_score <= 1.0 else int(risk_score)
        try:
            cur = conn.cursor()
            if self._use_mysql:
                cur.execute(f"""
                    INSERT INTO file_meta
                      (owner,original,sanitized,size_bytes,pii_count,pii_summary,
                       risk_score,vt_status,vt_detail,upload_ts,upload_dt)
                    VALUES ({ph},{ph},{ph},{ph},{ph},{ph},{ph},{ph},{ph},{ph},{ph})
                    ON DUPLICATE KEY UPDATE
                      sanitized={ph}, pii_count={ph}, pii_summary={ph},
                      risk_score={ph}, vt_status={ph}, vt_detail={ph}, upload_ts={ph}, upload_dt={ph}
                """, (owner, original, sanitized, size_bytes, pii_count,
                      json.dumps(pii_summary), risk, vt_status, vt_detail, ts, dt,
                      sanitized, pii_count, json.dumps(pii_summary),
                      risk, vt_status, vt_detail, ts, dt))
            else:
                cur.execute(f"""
                    INSERT OR REPLACE INTO file_meta
                      (owner,original,sanitized,size_bytes,pii_count,pii_summary,
                       risk_score,vt_status,vt_detail,upload_ts,upload_dt)
                    VALUES ({ph},{ph},{ph},{ph},{ph},{ph},{ph},{ph},{ph},{ph},{ph})
                """, (owner, original, sanitized, size_bytes, pii_count,
                      json.dumps(pii_summary), risk, vt_status, vt_detail, ts, dt))
            conn.commit()
            return True
        except Exception as e:
            print(f"[DB] register_upload error: {e}")
            return False
        finally:
            conn.close()

    def update_vt_status(self, owner: str, original: str,
                         status: str, detail: str):
        ph = self._ph()
        conn = self._conn()
        try:
            cur = conn.cursor()
            cur.execute(
                f"UPDATE file_meta SET vt_status={ph}, vt_detail={ph} "
                f"WHERE owner={ph} AND original={ph}",
                (status, detail, owner, original))
            conn.commit()
        finally:
            conn.close()

    def get_all_files(self) -> List[Dict]:
        conn = self._conn()
        try:
            cur = conn.cursor()
            cur.execute("SELECT * FROM file_meta ORDER BY upload_dt DESC")
            rows = cur.fetchall()
            cols = [d[0] for d in cur.description]
            result = []
            for row in rows:
                d = dict(zip(cols, row))
                try:
                    d["pii_summary"] = json.loads(d.get("pii_summary") or "{}")
                except Exception:
                    d["pii_summary"] = {}
                result.append(d)
            return result
        finally:
            conn.close()

    def get_user_files(self, owner: str) -> List[Dict]:
        ph = self._ph()
        conn = self._conn()
        try:
            cur = conn.cursor()
            cur.execute(
                f"SELECT * FROM file_meta WHERE owner={ph} ORDER BY upload_dt DESC",
                (owner,))
            rows = cur.fetchall()
            cols = [d[0] for d in cur.description]
            result = []
            for row in rows:
                d = dict(zip(cols, row))
                try:
                    d["pii_summary"] = json.loads(d.get("pii_summary") or "{}")
                except Exception:
                    d["pii_summary"] = {}
                result.append(d)
            return result
        finally:
            conn.close()

    def get_file_meta(self, original: str) -> Optional[Dict]:
        ph = self._ph()
        conn = self._conn()
        try:
            cur = conn.cursor()
            cur.execute(
                f"SELECT * FROM file_meta WHERE original={ph}", (original,))
            row = cur.fetchone()
            if not row:
                return None
            cols = [d[0] for d in cur.description]
            d = dict(zip(cols, row))
            try:
                d["pii_summary"] = json.loads(d.get("pii_summary") or "{}")
            except Exception:
                d["pii_summary"] = {}
            return d
        finally:
            conn.close()

    # ── VT scan cache ──────────────────────────────────────────────────────────

    def cache_vt_result(self, file_hash: str, filename: str,
                        status: str, detail: str):
        ph = self._ph()
        conn = self._conn()
        try:
            cur = conn.cursor()
            if self._use_mysql:
                cur.execute(
                    f"INSERT INTO vt_scans (file_hash,filename,vt_status,vt_detail) "
                    f"VALUES ({ph},{ph},{ph},{ph}) ON DUPLICATE KEY UPDATE "
                    f"vt_status={ph}, vt_detail={ph}",
                    (file_hash, filename, status, detail, status, detail))
            else:
                cur.execute(
                    f"INSERT OR REPLACE INTO vt_scans "
                    f"(file_hash,filename,vt_status,vt_detail) "
                    f"VALUES ({ph},{ph},{ph},{ph})",
                    (file_hash, filename, status, detail))
            conn.commit()
        finally:
            conn.close()

    def get_vt_cache(self, file_hash: str) -> Optional[Dict]:
        ph = self._ph()
        conn = self._conn()
        try:
            cur = conn.cursor()
            cur.execute(
                f"SELECT * FROM vt_scans WHERE file_hash={ph}", (file_hash,))
            row = cur.fetchone()
            if not row:
                return None
            cols = [d[0] for d in cur.description]
            return dict(zip(cols, row))
        finally:
            conn.close()

    # ── File blob storage ─────────────────────────────────────────────────────────

    def store_file_blob(self, owner: str, filename: str, file_data: bytes,
                        file_type: str = "") -> bool:
        """Store encrypted file content in the database."""
        ph = self._ph()
        conn = self._conn()
        dt = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        try:
            encrypted_data = encrypt_data(file_data)
            cur = conn.cursor()
            if self._use_mysql:
                cur.execute(f"""
                    INSERT INTO file_blobs (owner, filename, file_type, file_data, encrypted, upload_dt)
                    VALUES ({ph},{ph},{ph},{ph},1,{ph})
                    ON DUPLICATE KEY UPDATE file_data={ph}, upload_dt={ph}
                """, (owner, filename, file_type, encrypted_data, dt, encrypted_data, dt))
            else:
                cur.execute(f"""
                    INSERT OR REPLACE INTO file_blobs (owner, filename, file_type, file_data, encrypted, upload_dt)
                    VALUES ({ph},{ph},{ph},{ph},1,{ph})
                """, (owner, filename, file_type, encrypted_data, dt))
            conn.commit()
            return True
        except Exception as e:
            print(f"[DB] store_file_blob error: {e}")
            return False
        finally:
            conn.close()

    def get_file_blob(self, owner: str, filename: str) -> Optional[bytes]:
        """Retrieve and decrypt file content from database."""
        ph = self._ph()
        conn = self._conn()
        try:
            cur = conn.cursor()
            cur.execute(
                f"SELECT file_data, encrypted FROM file_blobs WHERE owner={ph} AND filename={ph}",
                (owner, filename))
            row = cur.fetchone()
            if not row:
                return None
            data = row[0] if not self._use_mysql else row[0]
            encrypted = row[1]
            if isinstance(data, memoryview):
                data = bytes(data)
            if encrypted:
                return decrypt_data(data)
            return data
        except Exception as e:
            print(f"[DB] get_file_blob error: {e}")
            return None
        finally:
            conn.close()

    def list_file_blobs(self, owner: str = None) -> list:
        """List stored file blobs. If owner=None, returns all (admin)."""
        ph = self._ph()
        conn = self._conn()
        try:
            cur = conn.cursor()
            if owner:
                cur.execute(
                    f"SELECT owner, filename, file_type, encrypted, upload_dt FROM file_blobs WHERE owner={ph} ORDER BY upload_dt DESC",
                    (owner,))
            else:
                cur.execute(
                    "SELECT owner, filename, file_type, encrypted, upload_dt FROM file_blobs ORDER BY upload_dt DESC")
            rows = cur.fetchall()
            cols = [d[0] for d in cur.description]
            return [dict(zip(cols, row)) for row in rows]
        except Exception as e:
            print(f"[DB] list_file_blobs error: {e}")
            return []
        finally:
            conn.close()

    def using_mysql(self) -> bool:
        return self._use_mysql
