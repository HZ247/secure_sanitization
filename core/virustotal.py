"""
core/virustotal.py — VirusTotal API v3 integration for PII Shield
=================================================================
Fixed issues:
  - Multipart POST was building boundary incorrectly (missing CRLF)
  - VT_API_KEY read once at import time — now re-read dynamically
  - URL scanning used wrong base64 encoding
  - Poll loop had no proper backoff and wrong endpoint parsing
  - Added proper error messages for missing API key
"""

import os, time, hashlib, json, base64
import urllib.request, urllib.error, urllib.parse
from typing import Optional, Dict

VT_BASE    = "https://www.virustotal.com/api/v3"
VT_TIMEOUT = 20   # seconds


def _api_key() -> str:
    """Always read API key fresh from environment (supports runtime config)."""
    return os.environ.get("VT_API_KEY", "").strip()


def _headers() -> dict:
    return {
        "x-apikey": _api_key(),
        "Accept":   "application/json",
    }


def is_available() -> bool:
    """Check if VT API key is configured."""
    return bool(_api_key())


def _vt_get(endpoint: str) -> Optional[dict]:
    """GET from VT API v3. Returns parsed JSON or None on error."""
    key = _api_key()
    if not key:
        return None
    url = f"{VT_BASE}/{endpoint.lstrip('/')}"
    req = urllib.request.Request(url, headers=_headers())
    try:
        with urllib.request.urlopen(req, timeout=VT_TIMEOUT) as resp:
            return json.loads(resp.read().decode())
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return {"not_found": True}
        body = ""
        try:
            body = e.read().decode()
        except Exception:
            pass
        print(f"[VT] HTTP {e.code} on GET {endpoint}: {body[:200]}")
        return None
    except urllib.error.URLError as e:
        print(f"[VT] Network error on GET {endpoint}: {e.reason}")
        return None
    except Exception as e:
        print(f"[VT] Unexpected error on GET {endpoint}: {e}")
        return None


def _vt_post_file(file_bytes: bytes, filename: str) -> Optional[dict]:
    """
    POST file bytes to VT /files for scanning.
    Builds a properly formed multipart/form-data body.
    """
    key = _api_key()
    if not key:
        return None

    # Sanitise filename for the Content-Disposition header
    safe_name = filename.replace('"', '').replace('\n', '').replace('\r', '')
    boundary  = "VTBoundary" + hashlib.md5(file_bytes[:64]).hexdigest()

    # Properly formed multipart body (each part ends with CRLF)
    body = (
        f"--{boundary}\r\n"
        f'Content-Disposition: form-data; name="file"; filename="{safe_name}"\r\n'
        f"Content-Type: application/octet-stream\r\n"
        f"\r\n"
    ).encode("utf-8") + file_bytes + f"\r\n--{boundary}--\r\n".encode("utf-8")

    headers = {
        "x-apikey":    key,
        "Accept":      "application/json",
        "Content-Type": f"multipart/form-data; boundary={boundary}",
    }

    url = f"{VT_BASE}/files"
    req = urllib.request.Request(url, data=body, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            return json.loads(resp.read().decode())
    except urllib.error.HTTPError as e:
        body_str = ""
        try:
            body_str = e.read().decode()
        except Exception:
            pass
        print(f"[VT] HTTP {e.code} on POST /files: {body_str[:300]}")
        return None
    except Exception as e:
        print(f"[VT] Upload error: {e}")
        return None


def _vt_post_url(target_url: str) -> Optional[dict]:
    """POST a URL to VT /urls for scanning."""
    key = _api_key()
    if not key:
        return None
    body = urllib.parse.urlencode({"url": target_url}).encode("utf-8")
    headers = {
        "x-apikey":     key,
        "Accept":       "application/json",
        "Content-Type": "application/x-www-form-urlencoded",
    }
    req = urllib.request.Request(f"{VT_BASE}/urls", data=body, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=VT_TIMEOUT) as resp:
            return json.loads(resp.read().decode())
    except Exception as e:
        print(f"[VT] URL post error: {e}")
        return None


def _file_hash(file_bytes: bytes) -> str:
    return hashlib.sha256(file_bytes).hexdigest()


def _parse_result(data: dict) -> Dict:
    """
    Normalise a VT file/URL analysis response into:
      {status, malicious, suspicious, clean, total, permalink, detail}
    """
    if not data or data.get("not_found"):
        return {
            "status": "not_found", "malicious": 0, "suspicious": 0,
            "clean": 0, "total": 0, "permalink": "", "detail": "Not found in VT",
        }

    attrs  = data.get("data", {}).get("attributes", {})
    stats  = attrs.get("last_analysis_stats", {})

    malicious  = int(stats.get("malicious",  0))
    suspicious = int(stats.get("suspicious", 0))
    harmless   = int(stats.get("harmless",   0))
    undetected = int(stats.get("undetected", 0))
    total      = malicious + suspicious + harmless + undetected

    if malicious > 0:
        status = "malicious"
    elif suspicious > 0:
        status = "suspicious"
    elif total > 0:
        status = "clean"
    else:
        status = "unknown"

    link   = (data.get("data", {}).get("links", {}).get("self", "")
              or attrs.get("permalink", ""))
    detail = (f"{malicious} malicious, {suspicious} suspicious, "
              f"{harmless} harmless out of {total} engines")

    return {
        "status":     status,
        "malicious":  malicious,
        "suspicious": suspicious,
        "clean":      harmless + undetected,
        "total":      total,
        "permalink":  link,
        "detail":     detail,
    }


# ── Public API ─────────────────────────────────────────────────────────────────

def scan_file(file_bytes: bytes, filename: str, db=None) -> Dict:
    """
    Scan a file via VirusTotal.
    1. Compute SHA-256 hash
    2. Check DB cache (avoid re-scanning same file)
    3. Check VT for existing hash report
    4. If not found, upload file for scanning and poll
    Returns normalised result dict.
    """
    if not is_available():
        return {
            "status":    "no_api_key",
            "detail":    "VirusTotal API key not configured — set VT_API_KEY env var",
            "malicious": 0, "suspicious": 0, "clean": 0, "total": 0,
        }

    sha256 = _file_hash(file_bytes)

    # 1. Check local cache
    if db:
        cached = db.get_vt_cache(sha256)
        if cached:
            return {
                "status":    cached["vt_status"],
                "detail":    cached["vt_detail"],
                "malicious": 0, "suspicious": 0, "clean": 0, "total": 0,
                "cached":    True,
            }

    # 2. Check existing VT report by hash
    data = _vt_get(f"files/{sha256}")
    if data and not data.get("not_found"):
        result = _parse_result(data)
    else:
        # 3. Upload file for analysis
        upload_resp = _vt_post_file(file_bytes, filename)
        if not upload_resp:
            return {
                "status": "error", "detail": "VT upload failed — check API key and network",
                "malicious": 0, "suspicious": 0, "clean": 0, "total": 0,
            }

        # The response contains an analysis ID under data.id
        analysis_id = (upload_resp.get("data", {}).get("id", "")
                       or upload_resp.get("data", {}).get("attributes", {}).get("id", ""))
        if not analysis_id:
            print(f"[VT] Upload response: {json.dumps(upload_resp)[:300]}")
            return {
                "status": "error", "detail": "No analysis ID returned from VT",
                "malicious": 0, "suspicious": 0, "clean": 0, "total": 0,
            }

        # 4. Poll for results — max 6 attempts, 5 s apart (30 s total)
        result = {
            "status": "pending", "detail": "Analysis queued by VirusTotal",
            "malicious": 0, "suspicious": 0, "clean": 0, "total": 0,
        }
        for attempt in range(6):
            time.sleep(5)
            poll = _vt_get(f"analyses/{analysis_id}")
            if not poll:
                continue
            poll_status = (poll.get("data", {}).get("attributes", {}).get("status", ""))
            print(f"[VT] Poll attempt {attempt+1}: status={poll_status}")
            if poll_status == "completed":
                file_data = _vt_get(f"files/{sha256}")
                if file_data:
                    result = _parse_result(file_data)
                break
            if poll_status in ("failed", "error"):
                result = {
                    "status": "error", "detail": "VT analysis failed",
                    "malicious": 0, "suspicious": 0, "clean": 0, "total": 0,
                }
                break

    # Cache result
    if db and result["status"] not in ("pending", "error", "no_api_key"):
        db.cache_vt_result(sha256, filename, result["status"], result["detail"])

    return result


def scan_url(url: str) -> Dict:
    """Scan a URL via VirusTotal."""
    if not is_available():
        return {"status": "no_api_key", "detail": "API key not configured",
                "malicious": 0, "suspicious": 0}

    # VT URL IDs use standard base64url of the URL (no padding)
    url_id = base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")

    # Try to get existing report first
    data = _vt_get(f"urls/{url_id}")
    if data and not data.get("not_found"):
        return _parse_result(data)

    # Submit for analysis
    resp = _vt_post_url(url)
    if not resp:
        return {"status": "error", "detail": "URL submission failed",
                "malicious": 0, "suspicious": 0}

    analysis_id = resp.get("data", {}).get("id", "")
    if not analysis_id:
        return {"status": "error", "detail": "No analysis ID for URL",
                "malicious": 0, "suspicious": 0}

    # Poll once
    time.sleep(5)
    poll = _vt_get(f"analyses/{analysis_id}")
    if poll and poll.get("data", {}).get("attributes", {}).get("status") == "completed":
        fresh = _vt_get(f"urls/{url_id}")
        if fresh:
            return _parse_result(fresh)

    return {"status": "pending", "detail": "URL analysis queued",
            "malicious": 0, "suspicious": 0}


def scan_ip(ip: str) -> Dict:
    """Scan an IP address via VirusTotal."""
    if not is_available():
        return {"status": "no_api_key", "detail": "API key not configured",
                "malicious": 0, "suspicious": 0}
    data = _vt_get(f"ip_addresses/{ip}")
    return _parse_result(data or {})


def scan_domain(domain: str) -> Dict:
    """Scan a domain via VirusTotal."""
    if not is_available():
        return {"status": "no_api_key", "detail": "API key not configured",
                "malicious": 0, "suspicious": 0}
    data = _vt_get(f"domains/{domain}")
    return _parse_result(data or {})
