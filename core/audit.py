"""
core/audit.py — Append-only audit logger with per-user file metadata tracking
"""

import json
from datetime import datetime
from pathlib import Path
from typing import List, Dict, Optional


class AuditLogger:
    LOG_FILE  = Path(__file__).parent.parent / "data" / "audit.jsonl"
    META_FILE = Path(__file__).parent.parent / "data" / "file_meta.json"

    def __init__(self):
        self.LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
        if not self.LOG_FILE.exists():
            self.LOG_FILE.touch()
        if not self.META_FILE.exists():
            self.META_FILE.write_text("{}")

    # ── Append-only log ────────────────────────────────────────────────────────
    def log(self, user: str, action: str, filename: str,
            detail: str = "", ip: str = ""):
        entry = {
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "user":      user,
            "action":    action,
            "filename":  filename,
            "detail":    detail,
            "ip":        ip,
        }
        with open(self.LOG_FILE, "a") as f:
            f.write(json.dumps(entry) + "\n")

    def get_logs(self, user: Optional[str] = None,
                 last_n: int = 500) -> List[Dict]:
        if not self.LOG_FILE.exists():
            return []
        entries = []
        try:
            for line in self.LOG_FILE.read_text().strip().split("\n"):
                if line.strip():
                    e = json.loads(line)
                    if user is None or e.get("user") == user:
                        entries.append(e)
        except Exception:
            pass
        return entries[-last_n:]

    # ── File metadata registry ─────────────────────────────────────────────────
    # Stores: {original_filename: {owner, size, upload_ts, sanitized, pii_count, risk}}
    def _load_meta(self) -> dict:
        try:
            return json.loads(self.META_FILE.read_text())
        except Exception:
            return {}

    def _save_meta(self, meta: dict):
        self.META_FILE.write_text(json.dumps(meta, indent=2))

    def register_upload(self, owner: str, original: str, sanitized: str,
                        size_bytes: int, pii_count: int,
                        pii_summary: dict, risk_score: float):
        meta = self._load_meta()
        meta[original] = {
            "owner":      owner,
            "original":   original,
            "sanitized":  sanitized,
            "size":       size_bytes,
            "pii_count":  pii_count,
            "pii_summary": pii_summary,
            "risk_score": round(risk_score * 100),
            "upload_ts":  datetime.now().strftime("%d %b %Y"),
            "upload_dt":  datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        }
        self._save_meta(meta)

    def get_all_files(self) -> List[dict]:
        return list(self._load_meta().values())

    def get_user_files(self, owner: str) -> List[dict]:
        return [v for v in self._load_meta().values()
                if v.get("owner") == owner]

    def get_file_meta(self, original: str) -> Optional[dict]:
        return self._load_meta().get(original)

    def delete_file_meta(self, original: str):
        meta = self._load_meta()
        meta.pop(original, None)
        self._save_meta(meta)
