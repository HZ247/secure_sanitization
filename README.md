# PII Shield v3 — Production Deployment Guide

> **Powered by TechTitans**  
> Secure PII detection, masking, and sanitization platform.

---

## 🚀 Quick Start (Docker)

```bash
git clone <repo> && cd pii_shield_v3
cp .env.example .env          # Edit credentials
docker-compose up -d
```

Open **http://localhost** → Login as `admin / admin123`

---

## ⚙️ Environment Variables (`.env`)

| Variable | Default | Description |
|---|---|---|
| `DB_HOST` | `localhost` | MySQL host |
| `DB_PORT` | `3306` | MySQL port |
| `DB_USER` | `piishield` | MySQL user |
| `DB_PASSWORD` | `piishield123` | MySQL password |
| `DB_NAME` | `piishield` | MySQL database name |
| `DB_ENCRYPT_KEY` | *(auto-generated)* | Fernet encryption key for file blobs — **save this!** |
| `JWT_SECRET` | `pii-shield-v3-change-me!` | JWT signing secret |
| `VT_API_KEY` | *(optional)* | VirusTotal API key |

> ⚠️ On first run, if `DB_ENCRYPT_KEY` is not set, one is auto-generated and printed to logs. **Copy and save it** in your `.env` file, or encrypted files cannot be decrypted after restart.

---

## 🌐 Accessing the Application

| URL | Purpose |
|---|---|
| `http://localhost/` | Login page (Admin + User tabs) |
| `http://localhost/admin` | Admin dashboard |
| `http://localhost/user` | User dashboard |
| `http://localhost/db-viewer` | **Browser-based Database Viewer** |

---

## 🗄️ Database Viewer (Evaluation / No Local Setup Required)

The **DB Viewer** is accessible entirely in-browser at `/db-viewer` — no local database client needed.

**How to access:**
1. Go to `http://localhost/db-viewer`
2. Log in with admin credentials (`admin / admin123`)
3. Browse all tables:
   - **Users** — all registered accounts, roles, last login
   - **File Metadata** — every uploaded/sanitized file with PII counts
   - **Stored Files** — encrypted file blobs (AES-256, downloadable)
   - **Audit Logs** — full activity timeline
   - **SQL Query** — run custom SELECT queries live

> All file contents stored in the database are **AES-256 Fernet encrypted** at rest. The viewer decrypts on download.

---

## 📁 Supported File Formats

| Format | Upload | Sanitize | Notes |
|---|---|---|---|
| `.pdf` | ✅ | ✅ | Text + table extraction |
| `.docx` | ✅ | ✅ | Paragraphs + tables |
| `.txt` | ✅ | ✅ | Line-by-line |
| `.csv` | ✅ | ✅ | Column-aware header detection |
| `.xlsx` / `.xls` | ✅ | ✅ | All sheets, all cells |
| `.json` | ✅ | ✅ | Recursive value masking |
| `.sql` | ✅ | ✅ | INSERT statement masking |
| `.md` | ✅ | ✅ | Markdown text |

> Files not in the above list will be **rejected at upload** with a clear error message.

---

## 🔍 Threats Monitoring Guide

The Threats Monitor is accessible from the **Admin Dashboard → Threats tab**.

### How to Check Threats

1. **Login as Admin** at `http://localhost/`
2. Navigate to **Admin Dashboard** (`/admin`)
3. Click the **"Threats"** tab in the sidebar
4. The panel auto-refreshes and shows all active alerts

### Threat Categories

| Severity | Type | Trigger Condition |
|---|---|---|
| 🔴 HIGH | **Brute Force Login** | ≥5 failed login attempts for same user |
| 🔴 HIGH | **Malware Upload Blocked** | VirusTotal flagged the file as malicious |
| 🔴 HIGH | **IP Blocked** | IP auto-blocked after repeated failures |
| 🟡 MEDIUM | **Mass Download** | User downloaded >10 files in session |
| 🟡 MEDIUM | **Multiple IP Access** | Same user accessed from >3 different IPs |
| 🔵 LOW | **Off-Hours Access** | Any action performed between 11 PM–7 AM |

### Manual Threat Checks via API

```bash
# Get all current threats (requires admin JWT token)
curl -H "Authorization: Bearer <token>" http://localhost/api/admin/threats

# Get security stats (rate limits, blocked IPs)
curl -H "Authorization: Bearer <token>" http://localhost/api/admin/security-stats

# Get full audit log (last 500 events)
curl -H "Authorization: Bearer <token>" http://localhost/api/admin/logs
```

### Reading Audit Logs

Each log entry contains:
```json
{
  "timestamp": "2026-03-07 14:22:10",
  "user":      "harsh",
  "action":    "upload_blocked_vt",
  "filename":  "malware.exe",
  "detail":    "VT flagged: Trojan.GenericKD",
  "ip":        "192.168.1.100"
}
```

Key action codes to watch:
- `login_failed` — failed login attempt
- `upload_blocked_vt` — malware blocked
- `upload_blocked` — file rejected (type/size)
- `sanitize` — PII sanitization completed
- `admin_dl_original` — admin downloaded original file

---

## 🔒 Sanitization Engine — What Gets Masked

The engine detects and masks **all of the following**:

| Category | Types Detected |
|---|---|
| **Identity** | PAN, Aadhaar, Passport, Voter ID, Driving Licence, GST |
| **Contact** | Phone (Indian +91), Email, UPI ID |
| **Financial** | Credit/Debit Card, CVV, IFSC, SWIFT, Bank Account |
| **Network** | IP Address (all 4 octets masked) |
| **Names** | Full person names (first letter kept, rest masked) |
| **Other** | Date of Birth, Pincode, URL |

### Masking Rules

| Type | Before | After |
|---|---|---|
| Name | `Priya Nair` | `P**** N***` |
| Phone | `+91 9876543210` | `+91 987*******` |
| Email | `priya@example.com` | `pr***@***.*` |
| PAN | `ABCDE1234F` | `**********` |
| Aadhaar | `2345 6789 0123` | `XXXX XXXX XXXX` |
| Passport | `U3015087` | `********` |
| IP | `192.168.1.1` | `***.***.*.* ` |

---

## 🐳 Docker Compose

```yaml
# docker-compose.yml already configured for:
# - Flask app (port 8000 internal)
# - MySQL 8.0 (port 3306 internal)
# - Nginx reverse proxy (port 80 external)
```

```bash
docker-compose up -d       # Start all services
docker-compose logs -f app # Stream app logs
docker-compose down        # Stop services
```

---

## 🛡️ Security Notes

- All passwords hashed with **Werkzeug PBKDF2-SHA256**
- All uploaded files stored encrypted with **AES-256 Fernet**
- JWT tokens expire after **8 hours**
- Rate limiting: 5 req/min for register, 8 req/min for login
- IPs auto-blocked after brute force detection
- All requests scanned for SQL injection / XSS patterns

---

*PII Shield v3 — Built by TechTitans*
