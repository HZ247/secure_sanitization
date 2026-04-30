# gunicorn.conf.py — Production Gunicorn configuration for PII Shield v2
import multiprocessing

# ── Binding ──────────────────────────────────────────────────
bind            = "0.0.0.0:8000"
backlog         = 512

# ── Workers ──────────────────────────────────────────────────
workers         = multiprocessing.cpu_count() * 2 + 1
worker_class    = "sync"
worker_connections = 1000
timeout         = 120        # Allow long sanitization jobs
keepalive       = 5
max_requests    = 1000       # Restart workers after N requests (memory safety)
max_requests_jitter = 100

# ── Logging ──────────────────────────────────────────────────
loglevel        = "info"
accesslog       = "logs/access.log"
errorlog        = "logs/error.log"
access_log_format = '%(h)s %(l)s %(u)s %(t)s "%(r)s" %(s)s %(b)s "%(f)s" "%(a)s" %(D)sµs'
capture_output  = True

# ── Security ─────────────────────────────────────────────────
limit_request_line   = 4096
limit_request_fields = 100
limit_request_field_size = 8190

# ── Process naming ───────────────────────────────────────────
proc_name       = "pii_shield"
