"""
PII Shield v3 — Production Flask Application
"""

import os, sys, io, json, traceback
from datetime import datetime, timedelta
from pathlib import Path

from flask import (Flask, request, jsonify, render_template,
                   send_from_directory, abort, g)
from flask_jwt_extended import (JWTManager, create_access_token,
                                jwt_required, get_jwt, get_jwt_identity)
from werkzeug.utils import secure_filename

BASE_DIR = Path(__file__).parent
sys.path.insert(0, str(BASE_DIR))

from core.audit    import AuditLogger
from core.database import Database
from parsers.file_processor import FileProcessor
from middleware.security import (
    rate_limit, login_guard, scan_request,
    record_login_failure, record_login_success,
    validate_upload, add_security_headers,
    get_blocked_ips, get_rate_stats, _client_ip
)
import core.virustotal as vt

UPLOAD_DIR    = BASE_DIR / "uploads"
SANITIZED_DIR = BASE_DIR / "sanitized"
DATA_DIR      = BASE_DIR / "data"
for d in (UPLOAD_DIR, SANITIZED_DIR, DATA_DIR):
    d.mkdir(parents=True, exist_ok=True)

app = Flask(__name__)
app.config.update(
    JWT_SECRET_KEY           = os.environ.get("JWT_SECRET", "pii-shield-v3-change-me!"),
    JWT_ACCESS_TOKEN_EXPIRES = timedelta(hours=8),
    MAX_CONTENT_LENGTH       = 50 * 1024 * 1024,
    JSON_SORT_KEYS           = False,
    PROPAGATE_EXCEPTIONS     = True,
)

jwt_mgr   = JWTManager(app)
audit     = AuditLogger()
db        = Database()
processor = FileProcessor(mode="mask")

@app.after_request
def _sec(resp):
    return add_security_headers(resp)

ALLOWED_EXT = {".pdf", ".docx", ".csv", ".xlsx", ".txt", ".json", ".sql", ".xls"}
def _allowed(fname): return Path(fname).suffix.lower() in ALLOWED_EXT
def _user_dir(u):
    d = UPLOAD_DIR / u; d.mkdir(exist_ok=True); return d
def _fmt(b):
    if not b: return "0B"
    if isinstance(b, str): return b
    if b<1024: return f"{b}B"
    if b<1048576: return f"{b/1024:.1f}KB"
    return f"{b/1048576:.1f}MB"

def sanitize_file(file_bytes: bytes, filename: str, username: str) -> dict:
    ext  = Path(filename).suffix.lower()
    stem = Path(filename).stem
    raw_text, metadata = processor.extract(file_bytes, ext, filename)
    entities  = processor.scan(raw_text)
    pii_count = len(entities)
    summary   = processor.get_summary(entities)
    risk_raw  = processor.get_risk_score(raw_text, entities)
    risk      = round(risk_raw * 100)   # normalize: 0.0–1.0 → 0–100 int, done once here
    pii_values = set(e.get("value","") for e in entities if e.get("value"))

    def _mask(v: str) -> str:
        for pv in sorted(pii_values, key=len, reverse=True):
            if pv and pv in v:
                v = v.replace(pv, "[REDACTED]")
        return v

    if ext == ".csv":
        try:
            out_bytes, out_ext = processor.rebuild(raw_text, file_bytes, ext, filename, entities, "mask", None)
        except Exception:
            # Fallback: simple text-level masking
            import csv as csv_mod
            content = file_bytes.decode("utf-8", errors="replace")
            buf = io.StringIO()
            writer = csv_mod.writer(buf)
            for row in csv_mod.reader(io.StringIO(content)):
                writer.writerow([_mask(c) for c in row])
            out_bytes = buf.getvalue().encode("utf-8")
            out_ext = ".csv"
    else:
        # .pdf, .docx, .xlsx — handled by processor.rebuild
        out_bytes, out_ext = processor.rebuild(raw_text, file_bytes, ext, filename, entities, "mask", None)

    return {"out_bytes":out_bytes,"out_ext":out_ext,
            "out_name":stem+"_sanitized"+out_ext,
            "pii_count":pii_count,"summary":summary,
            "risk":risk}

# ── Page routes ────────────────────────────────────────────────────────────────
@app.route("/")
def login_page():  return render_template("login.html")
@app.route("/admin")
def admin_page():  return render_template("admin.html")
@app.route("/user")
def user_page():   return render_template("user.html")

# ── Auth ───────────────────────────────────────────────────────────────────────
@app.route("/api/auth/register", methods=["POST"])
@scan_request
@rate_limit(limit=5)
def register():
    data     = request.get_json(silent=True) or {}
    username = str(data.get("username","")).strip()[:64]
    email    = str(data.get("email","")).strip()[:128]
    password = str(data.get("password",""))[:128]
    ip       = _client_ip()
    if not username or not email or not password:
        return jsonify({"error":"Username, email and password required"}),400
    if len(password) < 6:
        return jsonify({"error":"Password must be at least 6 characters"}),400
    if "@" not in email:
        return jsonify({"error":"Invalid email address"}),400
    ok, msg = db.create_user(username, email, password)
    if not ok:
        return jsonify({"error": msg}),409
    audit.log(username, "register", "", f"email={email}", ip=ip)
    return jsonify({"message": msg}),201

@app.route("/api/auth/check-username", methods=["POST"])
@rate_limit(limit=20)
def check_username():
    data     = request.get_json(silent=True) or {}
    username = str(data.get("username", "")).strip()[:64]
    if not username:
        return jsonify({"available": False}), 400
    existing = db.get_user(username)
    return jsonify({"available": existing is None})

@app.route("/api/auth/login", methods=["POST"])
@login_guard
@scan_request
@rate_limit(limit=8)
def login():
    data     = request.get_json(silent=True) or {}
    username = str(data.get("username","")).strip()[:64]
    password = str(data.get("password",""))[:128]
    ip       = _client_ip()
    if not username or not password:
        return jsonify({"error":"Username and password required"}),400
    user = db.verify_password(username, password)
    if not user:
        record_login_failure()
        audit.log("?","login_failed","",f"user={username}",ip=ip)
        return jsonify({"error":"Invalid username or password"}),401
    record_login_success()
    db.update_last_login(username)
    role  = user["role"]
    token = create_access_token(identity=username, additional_claims={"role":role})
    audit.log(username,"login","",f"role={role}",ip=ip)
    return jsonify({"token":token,"role":role,"username":username})

@app.route("/api/auth/logout", methods=["POST"])
@jwt_required()
def logout():
    audit.log(get_jwt_identity(),"logout","",ip=_client_ip())
    return jsonify({"message":"Logged out"})

# ── Shared upload processor ────────────────────────────────────────────────────
def _process_upload(username, files, do_sanitize, ip):
    results = []; total_pii = 0
    for file in files:
        if not file.filename: continue
        filename = secure_filename(file.filename)
        if not _allowed(filename):
            results.append({"file":filename,"status":"skipped","reason":"Unsupported type"})
            continue
        file_bytes = file.read()
        ok, reason = validate_upload(file_bytes, filename)
        if not ok:
            audit.log(username,"upload_blocked",filename,f"reason={reason}",ip=ip)
            results.append({"file":filename,"status":"blocked","reason":reason})
            continue
        vt_result = {"status":"no_api_key","detail":"VT not configured","malicious":0,"suspicious":0}
        if vt.is_available():
            try: vt_result = vt.scan_file(file_bytes, filename, db)
            except Exception as e: vt_result = {"status":"error","detail":str(e),"malicious":0,"suspicious":0}
        if vt_result.get("status") == "malicious":
            audit.log(username,"upload_blocked_vt",filename,f"vt={vt_result.get('detail','')}",ip=ip)
            results.append({"file":filename,"status":"blocked_vt",
                            "reason":f"VirusTotal: {vt_result.get('detail','')}","vt":vt_result})
            continue
        # Store blob only after ALL security checks pass
        db.store_file_blob(username, filename, file_bytes, Path(filename).suffix.lower())
        (UPLOAD_DIR / username).mkdir(exist_ok=True)
        (UPLOAD_DIR / username / filename).write_bytes(file_bytes)
        audit.log(username,"upload",filename,f"size={len(file_bytes)}",ip=ip)
        r = {"file":filename,"size":_fmt(len(file_bytes)),"status":"uploaded",
             "vt_status":vt_result.get("status","unknown"),"vt":vt_result}
        if do_sanitize:
            try:
                san = sanitize_file(file_bytes, filename, username)
                (SANITIZED_DIR / san["out_name"]).write_bytes(san["out_bytes"])
                total_pii += san["pii_count"]
                db.register_upload(owner=username,original=filename,sanitized=san["out_name"],
                    size_bytes=len(file_bytes),pii_count=san["pii_count"],pii_summary=san["summary"],
                    risk_score=san["risk"],vt_status=vt_result.get("status","unknown"),
                    vt_detail=vt_result.get("detail",""))
                audit.log(username,"sanitize",filename,f"pii={san['pii_count']}",ip=ip)
                r.update({"status":"sanitized","sanitized_file":san["out_name"],
                          "pii_found":san["pii_count"],"pii_summary":san["summary"],"risk":san["risk"]})
            except Exception as e:
                traceback.print_exc()
                db.register_upload(owner=username,original=filename,sanitized="",
                    size_bytes=len(file_bytes),pii_count=0,pii_summary={},risk_score=0,
                    vt_status=vt_result.get("status","unknown"),vt_detail=vt_result.get("detail",""))
                r["sanitize_error"] = str(e)
        else:
            db.register_upload(owner=username,original=filename,sanitized="",
                size_bytes=len(file_bytes),pii_count=0,pii_summary={},risk_score=0,
                vt_status=vt_result.get("status","unknown"),vt_detail=vt_result.get("detail",""))
        results.append(r)
    return {"results":results,"total_pii":total_pii}

# ── User endpoints ─────────────────────────────────────────────────────────────
@app.route("/api/user/upload", methods=["POST"])
@jwt_required()
@rate_limit(limit=30)
def user_upload():
    username = get_jwt_identity()
    if "files" not in request.files: return jsonify({"error":"No files"}),400
    r = _process_upload(username, request.files.getlist("files"), False, _client_ip())
    if not r["results"]: return jsonify({"error":"No valid files"}),400
    return jsonify(r)

@app.route("/api/user/upload-sanitize", methods=["POST"])
@jwt_required()
@rate_limit(limit=20)
def user_upload_sanitize():
    username = get_jwt_identity()
    if "files" not in request.files: return jsonify({"error":"No files"}),400
    r = _process_upload(username, request.files.getlist("files"), True, _client_ip())
    if not r["results"]: return jsonify({"error":"No valid files"}),400
    return jsonify(r)

@app.route("/api/user/my-files")
@jwt_required()
def user_my_files():
    files = db.get_user_files(get_jwt_identity())
    for f in files: f["size_str"] = _fmt(f.get("size_bytes",0))
    return jsonify({"files":files})

@app.route("/api/user/my-original/<path:filename>")
@jwt_required()
def user_download_original(filename):
    username = get_jwt_identity()
    safe = secure_filename(filename)
    meta = db.get_file_meta(safe)
    if not meta or meta.get("owner") != username: abort(403)
    audit.log(username,"download_original",safe,ip=_client_ip())
    return send_from_directory(str(_user_dir(username)), safe, as_attachment=True)

@app.route("/api/user/sanitized-files")
@jwt_required()
def user_sanitized_files():
    files = [{"sanitized":m["sanitized"],"original":m["original"],"owner":m["owner"],
              "pii_count":m["pii_count"],"risk_score":m["risk_score"],"upload_ts":m["upload_ts"],
              "size":_fmt(m.get("size_bytes",0)),"vt_status":m.get("vt_status","unknown")}
             for m in db.get_all_files() if m.get("sanitized")]
    return jsonify({"files":files})

@app.route("/api/user/download-sanitized/<path:filename>")
@jwt_required()
def user_download_sanitized(filename):
    username = get_jwt_identity()
    safe = secure_filename(filename)
    audit.log(username,"download_sanitized",safe,ip=_client_ip())
    return send_from_directory(str(SANITIZED_DIR), safe, as_attachment=True)

@app.route("/api/user/sanitize-file", methods=["POST"])
@jwt_required()
@rate_limit(limit=20)
def user_sanitize_existing():
    username = get_jwt_identity()
    ip       = _client_ip()
    data     = request.get_json(silent=True) or {}
    filename = secure_filename(str(data.get("filename","")))
    meta     = db.get_file_meta(filename)
    if not meta or meta.get("owner") != username:
        return jsonify({"error":"File not found or access denied"}),404
    fpath = _user_dir(username) / filename
    if not fpath.exists():
        return jsonify({"error":"File not found on disk"}),404
    try:
        file_bytes = fpath.read_bytes()
        san = sanitize_file(file_bytes, filename, username)
        (SANITIZED_DIR / san["out_name"]).write_bytes(san["out_bytes"])
        db.register_upload(owner=username,original=filename,sanitized=san["out_name"],
            size_bytes=len(file_bytes),pii_count=san["pii_count"],pii_summary=san["summary"],
            risk_score=san["risk"],vt_status=meta.get("vt_status","unknown"),
            vt_detail=meta.get("vt_detail",""))
        audit.log(username,"sanitize",filename,f"pii={san['pii_count']}",ip=ip)
        return jsonify({"status":"sanitized","sanitized_file":san["out_name"],
                        "pii_found":san["pii_count"],"pii_summary":san["summary"],"risk":san["risk"]})
    except Exception as e:
        traceback.print_exc()
        return jsonify({"error":str(e)}),500

@app.route("/api/vt/scan-url", methods=["POST"])
@jwt_required()
@rate_limit(limit=10)
def vt_scan_url():
    data   = request.get_json(silent=True) or {}
    target = str(data.get("target","")).strip()
    kind   = str(data.get("kind","url"))
    if not target: return jsonify({"error":"target required"}),400
    if not vt.is_available():
        return jsonify({"error":"VirusTotal API key not configured","status":"no_api_key"}),503
    if kind == "ip":       result = vt.scan_ip(target)
    elif kind == "domain": result = vt.scan_domain(target)
    else:                  result = vt.scan_url(target)
    audit.log(get_jwt_identity(),"vt_scan",target,f"kind={kind}",ip=_client_ip())
    return jsonify(result)

# ── Admin endpoints ────────────────────────────────────────────────────────────
@app.route("/api/admin/upload", methods=["POST"])
@jwt_required()
@rate_limit(limit=20)
def admin_upload():
    if get_jwt().get("role") != "admin": return jsonify({"error":"Admin only"}),403
    if "files" not in request.files: return jsonify({"error":"No files"}),400
    username = get_jwt_identity()
    r = _process_upload(username, request.files.getlist("files"), True, _client_ip())
    if not r["results"]: return jsonify({"error":"No valid files uploaded"}),400
    r["message"] = f"{len(r['results'])} file(s) processed"
    return jsonify(r)

@app.route("/api/admin/all-files")
@jwt_required()
def admin_all_files():
    if get_jwt().get("role") != "admin": return jsonify({"error":"Admin only"}),403
    files = db.get_all_files()
    for f in files: f["size_str"] = _fmt(f.get("size_bytes",0))
    return jsonify({"files":files})

@app.route("/api/admin/download-original/<path:owner>/<path:filename>")
@jwt_required()
def admin_download_original(owner, filename):
    if get_jwt().get("role") != "admin": return jsonify({"error":"Admin only"}),403
    so = secure_filename(owner); sf = secure_filename(filename)
    audit.log(get_jwt_identity(),"admin_dl_original",sf,f"owner={so}",ip=_client_ip())
    return send_from_directory(str(UPLOAD_DIR/so), sf, as_attachment=True)

@app.route("/api/admin/download-sanitized/<path:filename>")
@jwt_required()
def admin_download_sanitized(filename):
    if get_jwt().get("role") != "admin": return jsonify({"error":"Admin only"}),403
    safe = secure_filename(filename)
    audit.log(get_jwt_identity(),"admin_dl_sanitized",safe,ip=_client_ip())
    return send_from_directory(str(SANITIZED_DIR), safe, as_attachment=True)

@app.route("/api/admin/logs")
@jwt_required()
def get_logs():
    if get_jwt().get("role") != "admin": return jsonify({"error":"Admin only"}),403
    logs = audit.get_logs(last_n=500)
    return jsonify({"logs":logs,"total":len(logs)})

@app.route("/api/admin/users")
@jwt_required()
def admin_users():
    if get_jwt().get("role") != "admin": return jsonify({"error":"Admin only"}),403
    users = db.list_users()
    for u in users: u.pop("password_hash",None)
    return jsonify({"users":users})

@app.route("/api/admin/users/<username>/toggle", methods=["POST"])
@jwt_required()
def admin_toggle_user(username):
    if get_jwt().get("role") != "admin": return jsonify({"error":"Admin only"}),403
    if username == "admin": return jsonify({"error":"Cannot disable admin"}),400
    user = db.get_user(username)
    if not user: return jsonify({"error":"User not found"}),404
    new_state = not bool(user.get("is_active",True))
    db.set_user_active(username, new_state)
    return jsonify({"username":username,"active":new_state})

@app.route("/api/admin/threats")
@jwt_required()
def detect_threats():
    if get_jwt().get("role") != "admin": return jsonify({"error":"Admin only"}),403
    from collections import defaultdict
    all_logs = audit.get_logs(last_n=1000)
    alerts = []; fail_map = defaultdict(list); dl_map = defaultdict(int)
    ip_map = defaultdict(set); oh_seen = set()
    for e in all_logs:
        action=e.get("action",""); user=e.get("user","?"); ip=e.get("ip","")
        ts=e.get("timestamp",""); fname=e.get("filename","")
        if action=="login_failed": fail_map[user].append(ts)
        if action in ("download_sanitized","download_original","admin_dl_original","admin_dl_sanitized"):
            dl_map[user]+=1
        if ip and ip!="unknown": ip_map[user].add(ip)
        if action=="upload_blocked_vt":
            alerts.append({"severity":"HIGH","type":"Malware Upload Blocked",
                           "user":user,"detail":f"VT flagged: {fname}","time":ts})
        if user not in oh_seen:
            try:
                hour=int(ts.split(" ")[1].split(":")[0])
                if hour<7 or hour>=23:
                    oh_seen.add(user)
                    alerts.append({"severity":"LOW","type":"Off-Hours Access",
                                   "user":user,"detail":f"Action at {ts}","time":ts})
            except: pass
    for user,attempts in fail_map.items():
        if len(attempts)>=5:
            alerts.append({"severity":"HIGH","type":"Brute Force Login",
                           "user":user,"detail":f"{len(attempts)} failed attempts","time":attempts[-1]})
    for user,count in dl_map.items():
        if count>10:
            alerts.append({"severity":"MEDIUM","type":"Mass Download","user":user,
                           "detail":f"{count} downloads","time":datetime.now().strftime("%Y-%m-%d %H:%M:%S")})
    for user,ips in ip_map.items():
        if len(ips)>3:
            alerts.append({"severity":"MEDIUM","type":"Multiple IP Access","user":user,
                           "detail":f"{len(ips)} IPs: {', '.join(list(ips)[:4])}",
                           "time":datetime.now().strftime("%Y-%m-%d %H:%M:%S")})
    for b in get_blocked_ips():
        alerts.append({"severity":"HIGH","type":"IP Blocked","user":"system",
                       "detail":f"IP {b['ip']} blocked {b['until']}s more",
                       "time":datetime.now().strftime("%Y-%m-%d %H:%M:%S")})
    sev_order={"HIGH":0,"MEDIUM":1,"LOW":2}
    alerts.sort(key=lambda a: sev_order.get(a["severity"],3))
    return jsonify({"alerts":alerts,"total":len(alerts),"stats":get_rate_stats()})

@app.route("/api/admin/security-stats")
@jwt_required()
def security_stats():
    if get_jwt().get("role") != "admin": return jsonify({"error":"Admin only"}),403
    return jsonify(get_rate_stats())

# ── DB Viewer (browser-accessible, admin only) ─────────────────────────────
@app.route("/db-viewer")
def db_viewer_page():
    return render_template("db_viewer.html")

@app.route("/api/db/tables")
@jwt_required()
def db_tables():
    if get_jwt().get("role") != "admin": return jsonify({"error":"Admin only"}),403
    conn = db._conn()
    try:
        cur = conn.cursor()
        if db._use_mysql:
            cur.execute("SHOW TABLES")
        else:
            cur.execute("SELECT name FROM sqlite_master WHERE type='table'")
        rows = cur.fetchall()
        return jsonify({"tables": [r[0] for r in rows]})
    finally:
        conn.close()

@app.route("/api/db/query", methods=["POST"])
@jwt_required()
def db_query():
    if get_jwt().get("role") != "admin": return jsonify({"error":"Admin only"}),403
    data = request.get_json(silent=True) or {}
    sql  = str(data.get("sql","")).strip()
    # Only allow SELECT queries for safety
    if not sql.upper().startswith("SELECT"):
        return jsonify({"error":"Only SELECT queries allowed"}),400
    # Block sensitive queries
    blocked = ["file_data","password_hash","file_blobs"]
    if any(b.lower() in sql.lower() for b in ["password_hash"]):
        return jsonify({"error":"Blocked: cannot query password hashes"}),403
    conn = db._conn()
    try:
        cur = conn.cursor()
        cur.execute(sql)
        rows = cur.fetchall()
        cols = [d[0] for d in cur.description]
        results = []
        for row in rows:
            rec = {}
            for c, v in zip(cols, row):
                if isinstance(v, (bytes, memoryview)):
                    rec[c] = "[BINARY DATA]"
                else:
                    rec[c] = v
            results.append(rec)
        return jsonify({"columns":cols,"rows":results,"count":len(results)})
    except Exception as e:
        return jsonify({"error":str(e)}),400
    finally:
        conn.close()

@app.route("/api/db/stats")
@jwt_required()
def db_stats():
    if get_jwt().get("role") != "admin": return jsonify({"error":"Admin only"}),403
    users  = db.list_users()
    files  = db.get_all_files()
    blobs  = db.list_file_blobs()
    logs   = audit.get_logs(last_n=1000)
    total_pii = sum(f.get("pii_count",0) for f in files)
    return jsonify({
        "total_users":   len(users),
        "total_files":   len(files),
        "total_blobs":   len(blobs),
        "total_pii":     total_pii,
        "total_logs":    len(logs),
        "db_type":       "mysql" if db.using_mysql() else "sqlite",
        "encryption":    True,
    })

@app.route("/api/db/users-table")
@jwt_required()
def db_users_table():
    if get_jwt().get("role") != "admin": return jsonify({"error":"Admin only"}),403
    users = db.list_users()
    for u in users:
        u.pop("password_hash", None)  # Never expose hashes
    return jsonify({"users": users})

@app.route("/api/db/files-table")
@jwt_required()
def db_files_table():
    if get_jwt().get("role") != "admin": return jsonify({"error":"Admin only"}),403
    files = db.get_all_files()
    for f in files:
        f["size_str"] = _fmt(f.get("size_bytes",0))
    return jsonify({"files": files})

@app.route("/api/db/blobs-table")
@jwt_required()
def db_blobs_table():
    if get_jwt().get("role") != "admin": return jsonify({"error":"Admin only"}),403
    blobs = db.list_file_blobs()
    return jsonify({"blobs": blobs})

@app.route("/api/db/download-blob/<path:owner>/<path:filename>")
@jwt_required()
def db_download_blob(owner, filename):
    if get_jwt().get("role") != "admin": return jsonify({"error":"Admin only"}),403
    data = db.get_file_blob(owner, filename)
    if not data: return jsonify({"error":"Not found"}),404
    from flask import Response
    audit.log(get_jwt_identity(),"db_download_blob",filename,f"owner={owner}",ip=_client_ip())
    return Response(data, mimetype="application/octet-stream",
                    headers={"Content-Disposition": f"attachment; filename={filename}"})

@app.route("/api/health")
def health():
    return jsonify({"status":"ok","version":"3.0",
                    "db":"mysql" if db.using_mysql() else "sqlite",
                    "vt":vt.is_available(),"formats":sorted(ALLOWED_EXT)})

@app.errorhandler(400)
def e400(e): return jsonify({"error":"Bad request"}),400
@app.errorhandler(403)
def e403(e): return jsonify({"error":"Access denied"}),403
@app.errorhandler(404)
def e404(e): return jsonify({"error":"Not found"}),404
@app.errorhandler(413)
def e413(e): return jsonify({"error":"File too large (max 50MB)"}),413
@app.errorhandler(429)
def e429(e): return jsonify({"error":"Too many requests"}),429
@app.errorhandler(500)
def e500(e): return jsonify({"error":"Internal server error"}),500

if __name__ == "__main__":
    print("\n" + "="*55)
    print("  PII Shield v3  —  http://localhost:8000")
    print("  Default: admin / admin123")
    print("="*55 + "\n")
    app.run(debug=False, host="0.0.0.0", port=8000)
