# PII Shield v2 — Production Dockerfile
FROM python:3.11-slim

# Metadata
LABEL maintainer="PII Shield"
LABEL version="2.0"

# Security: run as non-root
RUN groupadd -r piishield && useradd -r -g piishield piishield

# System deps for pdfplumber, reportlab, python-docx
RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc \
    libffi-dev \
    libssl-dev \
    poppler-utils \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Install Python deps first (layer caching)
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt \
    && python -m spacy download en_core_web_sm

# Copy application
COPY . .

# Create runtime directories
RUN mkdir -p uploads sanitized data logs \
    && chown -R piishield:piishield /app

# Switch to non-root user
USER piishield

# Health check
HEALTHCHECK --interval=30s --timeout=10s --start-period=15s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:8000/api/health')"

EXPOSE 8000

# Use gunicorn for production
CMD ["gunicorn", "-c", "gunicorn.conf.py", "app:app"]
