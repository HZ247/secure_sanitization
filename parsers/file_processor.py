"""
parsers/file_processor.py  —  Multi-Format PII File Processor
==============================================================
Supported formats:
  PDF   — extract text + tables → detect → mask → rebuild clean PDF
  DOCX  — extract paragraphs + tables → mask → rebuild DOCX
  TXT   — line-by-line detection → masked text file
  CSV   — per-cell detection using table-aware columns → masked CSV
  JSON  — recursive value masking → masked JSON
  SQL   — mask VALUES(...) in INSERT statements → masked SQL

Output format rules (fixes from sanitized PDF analysis):
  • Tables rebuilt with proper column alignment and borders
  • No collapsed/concatenated cells
  • Paragraph text masked inline — sentence structure preserved
  • Log lines masked field-by-field — key=value format kept
  • No duplicate table output
  • Each file type outputs in its own native format
"""

import re
import io
import json
import csv
import os
import sys
from pathlib import Path
from typing import List, Dict, Tuple, Optional, Any

sys.path.insert(0, str(Path(__file__).parent.parent))
from core.detector import PIIDetector
from core.masker   import PIIMasker, _partial_mask, REDACT_PLACEHOLDERS

# ── Singleton detector & masker ──────────────────────────────
_detector = PIIDetector()
_masker   = PIIMasker()   # shared singleton; PIIMasker is stateless


def _mask_text(text: str, mode: str = "mask") -> str:
    """Detect PII in free text and return masked version."""
    if not text or not text.strip():
        return text
    entities = _detector.detect_all(text)
    if not entities:
        return text
    result, _ = PIIMasker().mask(text, entities, mode=mode)
    return result


def _mask_cell(value: str, forced_type: str = None,
               mode: str = "mask") -> str:
    """Mask a single table/CSV cell, using column-type hint if known."""
    v = str(value or "").strip()
    if not v:
        return v
    if forced_type:
        if mode == "redact":
            return REDACT_PLACEHOLDERS.get(
                forced_type, f"[{forced_type} REDACTED]")
        elif mode == "mask":
            return _partial_mask(v, forced_type)
    return _mask_text(v, mode)


# ── Column header → PII type map ─────────────────────────────
_HEADER_MAP: Dict[str, str] = {
    "phone": "PHONE",    "mobile": "PHONE",    "contact": "PHONE",
    "email": "EMAIL",    "e-mail": "EMAIL",
    "pan":   "PAN",      "pan no": "PAN",      "pan card": "PAN",
    "aadhaar": "AADHAAR","aadhaar no": "AADHAAR","uid": "AADHAAR",
    "name":  "NAME",
    "address": "ADDRESS",
    "dob":   "DOB",      "date of birth": "DOB",
    "account": "ACCOUNT","account no": "ACCOUNT",
    "ifsc":  "IFSC",
    "card":  "CREDIT_CARD","card no": "CREDIT_CARD",
    "ssn":   "SSN",
    "passport": "PASSPORT",
    "voter": "VOTER_ID",
    "ip":    "IP",
    "pincode": "PINCODE",
    "gst":   "GST",      "gstin": "GST",
}

def _get_col_type(header: str) -> Optional[str]:
    h = str(header or "").lower().strip()
    for key, ptype in _HEADER_MAP.items():
        if key in h:
            return ptype
    return None


# ─────────────────────────────────────────────────────────────
# LOG LINE HELPERS
# ─────────────────────────────────────────────────────────────

def _is_log_line(line: str) -> bool:
    """Return True if line looks like key=value log entry."""
    return bool(re.search(r'\b\w+=\S+.*\b\w+=\S+', line))


def _is_section_header(line: str) -> bool:
    return (line.endswith(':') and len(line) < 60 and
            not re.search(r'@|\d{4}', line))


def _mask_log_line(line: str, mode: str) -> str:
    """Mask PII values in key=value log lines, keep key names."""
    _SKIP_LOG_KEYS = {'device', 'user', 'event', 'action',
                      'status', 'result', 'type', 'level'}

    def replace_val(m):
        key = m.group(1)
        val = m.group(2)
        if key.lower() in _SKIP_LOG_KEYS:
            return m.group(0)
        return f"{key}={_mask_text(val, mode)}"

    return re.sub(r'(\w+)=(\S+)', replace_val, line)


# ─────────────────────────────────────────────────────────────
# PDF PROCESSOR
# ─────────────────────────────────────────────────────────────

def process_pdf(input_path: str,
                output_path: str,
                mode: str = "mask") -> Dict:
    """
    Extract text + tables from PDF → mask PII → rebuild clean PDF.

    Key fix: uses pdfplumber crop() to exclude table bounding boxes
    before text extraction — prevents table rows being processed
    twice (once as table cells, once as raw text blob).
    """
    try:
        import pdfplumber
        from reportlab.lib.pagesizes import A4
        from reportlab.lib import colors
        from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
        from reportlab.lib.units import mm
        from reportlab.platypus import (
            SimpleDocTemplate, Paragraph, Spacer,
            Table, TableStyle, PageBreak
        )
        from reportlab.lib.enums import TA_LEFT, TA_CENTER, TA_JUSTIFY
    except ImportError as e:
        return {"error": f"Missing library: {e}", "status": "error"}

    styles = getSampleStyleSheet()

    # ── Paragraph styles ──────────────────────────────────────
    doc_title_style = ParagraphStyle(
        'DocTitle', parent=styles['Normal'],
        fontSize=14, fontName='Helvetica-Bold',
        spaceAfter=10, spaceBefore=4,
        textColor=colors.HexColor('#1a1a2e'),
    )
    body_style = ParagraphStyle(
        'Body', parent=styles['Normal'],
        fontSize=9, leading=14,
        spaceAfter=5, spaceBefore=2,
        alignment=TA_JUSTIFY,
    )
    section_style = ParagraphStyle(
        'Section', parent=styles['Normal'],
        fontSize=10, fontName='Helvetica-Bold',
        spaceBefore=10, spaceAfter=4,
        textColor=colors.HexColor('#2c3e50'),
    )
    log_style = ParagraphStyle(
        'Log', parent=styles['Normal'],
        fontSize=8, fontName='Courier',
        leading=12, spaceAfter=2,
        backColor=colors.HexColor('#f4f4f4'),
        leftIndent=6, rightIndent=6,
    )
    th_style = ParagraphStyle(
        'TH', parent=styles['Normal'],
        fontSize=8, fontName='Helvetica-Bold',
        textColor=colors.white,
        alignment=TA_CENTER,
        leading=10,
    )
    td_style = ParagraphStyle(
        'TD', parent=styles['Normal'],
        fontSize=8, leading=11,
        alignment=TA_LEFT,
    )

    story      = []
    total_ents = 0
    page_w     = A4[0] - 40 * mm   # usable width

    with pdfplumber.open(input_path) as pdf:
        num_pages = len(pdf.pages)

        for page_idx, page in enumerate(pdf.pages):

            if page_idx > 0:
                story.append(PageBreak())

            # ── Detect table regions on this page ─────────────
            # pdfplumber.find_tables() returns table objects with .bbox
            # We collect all table bboxes so we can CROP them out
            # of the text extraction pass — prevents double-processing.
            found_tables   = page.find_tables()
            table_bboxes   = [t.bbox for t in found_tables]   # (x0,top,x1,bottom)
            raw_tables     = page.extract_tables() or []

            # ── Build masked ReportLab tables ─────────────────
            seen_sigs: set = set()

            for table in raw_tables:
                if not table or not table[0]:
                    continue

                # Deduplicate by header signature
                sig = tuple(str(h or '').strip().lower() for h in table[0])
                if sig in seen_sigs:
                    continue
                seen_sigs.add(sig)

                headers   = [str(h or '').strip() for h in table[0]]
                col_types = [_get_col_type(h) for h in headers]

                # Header row
                masked_data = [[Paragraph(h, th_style) for h in headers]]

                # Data rows — mask each cell individually
                for row in table[1:]:
                    if not row:
                        continue
                    masked_row = []
                    for ci, cell in enumerate(row):
                        cv    = str(cell or '').strip()
                        ftype = (col_types[ci]
                                 if ci < len(col_types) else None)
                        if not cv:
                            masked_row.append(Paragraph('', td_style))
                            continue
                        ents        = _detector.detect_all(cv)
                        total_ents += len(ents)
                        masked_cv   = _mask_cell(cv, ftype, mode)
                        masked_row.append(Paragraph(masked_cv, td_style))
                    masked_data.append(masked_row)

                # Column widths by content type
                weights = []
                for h in headers:
                    hl = h.lower()
                    if 'name'    in hl: weights.append(1.5)
                    elif 'email' in hl: weights.append(2.0)
                    elif 'aadhaar' in hl or 'uid' in hl:
                        weights.append(1.4)
                    elif 'phone'  in hl or 'mobile' in hl:
                        weights.append(1.3)
                    elif 'pan'   in hl: weights.append(1.2)
                    else:               weights.append(1.0)

                col_widths = [page_w * w / sum(weights) for w in weights]

                tbl = Table(masked_data,
                            colWidths=col_widths,
                            repeatRows=1)
                tbl.setStyle(TableStyle([
                    ('BACKGROUND',    (0, 0), (-1, 0),
                     colors.HexColor('#2c3e50')),
                    ('TEXTCOLOR',     (0, 0), (-1, 0), colors.white),
                    ('FONTNAME',      (0, 0), (-1, 0), 'Helvetica-Bold'),
                    ('FONTSIZE',      (0, 0), (-1, 0), 8),
                    ('ALIGN',         (0, 0), (-1, 0), 'CENTER'),
                    ('BOTTOMPADDING', (0, 0), (-1, 0), 6),
                    ('TOPPADDING',    (0, 0), (-1, 0), 6),
                    ('FONTNAME',      (0, 1), (-1, -1), 'Helvetica'),
                    ('FONTSIZE',      (0, 1), (-1, -1), 8),
                    ('ROWBACKGROUNDS',(0, 1), (-1, -1),
                     [colors.white, colors.HexColor('#f0f4f8')]),
                    ('TOPPADDING',    (0, 1), (-1, -1), 4),
                    ('BOTTOMPADDING', (0, 1), (-1, -1), 4),
                    ('LEFTPADDING',   (0, 0), (-1, -1), 5),
                    ('RIGHTPADDING',  (0, 0), (-1, -1), 5),
                    ('VALIGN',        (0, 0), (-1, -1), 'MIDDLE'),
                    ('GRID',          (0, 0), (-1, -1),
                     0.4, colors.HexColor('#ced4da')),
                    ('LINEBELOW',     (0, 0), (-1, 0),
                     1.5, colors.HexColor('#1a1a2e')),
                    ('BOX',           (0, 0), (-1, -1),
                     1.0, colors.HexColor('#2c3e50')),
                ]))
                story.append(tbl)
                story.append(Spacer(1, 10))

            # ── Extract text EXCLUDING table regions ──────────
            # Crop the page to remove each table's bounding box.
            # This ensures table rows never appear in the text pass.
            if table_bboxes:
                # Build list of non-table vertical bands
                page_h  = page.height
                page_w_ = page.width
                # Sort table bboxes by top position
                sorted_bboxes = sorted(table_bboxes, key=lambda b: b[1])

                # Collect text-only regions: strips above/below/between tables
                text_regions = []
                prev_bottom  = 0
                for bbox in sorted_bboxes:
                    x0, top, x1, bottom = bbox
                    if top > prev_bottom + 2:
                        # Region above this table
                        text_regions.append(
                            (0, prev_bottom, page_w_, top))
                    prev_bottom = bottom
                # Region below last table
                if prev_bottom < page_h - 2:
                    text_regions.append(
                        (0, prev_bottom, page_w_, page_h))

                # Extract text from non-table regions only
                lines_all = []
                for region in text_regions:
                    try:
                        crop  = page.crop(region)
                        chunk = crop.extract_text()
                        if chunk:
                            lines_all.extend(chunk.split('\n'))
                    except Exception:
                        pass
            else:
                # No tables — use full page text
                full_text = page.extract_text() or ""
                lines_all = full_text.split('\n')

            # ── Render text lines ─────────────────────────────
            title_added = (page_idx > 0)   # title only on page 1
            para_buf    = []

            def flush_para():
                nonlocal para_buf
                if para_buf:
                    pt = ' '.join(para_buf).strip()
                    if pt:
                        masked_pt = _mask_text(pt, mode)
                        story.append(Paragraph(masked_pt, body_style))
                    para_buf = []

            for line in lines_all:
                line = line.strip()
                if not line:
                    flush_para()
                    story.append(Spacer(1, 3))
                    continue

                # Document title — first line on page 1
                if not title_added and len(line) > 15:
                    flush_para()
                    story.append(Paragraph(line, doc_title_style))
                    title_added = True
                    continue

                # Section header (e.g. "System Security Logs:")
                if _is_section_header(line):
                    flush_para()
                    story.append(Paragraph(line, section_style))
                    continue

                # Log / key=value line
                if _is_log_line(line):
                    flush_para()
                    total_ents += len(_detector.detect_all(line))
                    masked_log  = _mask_log_line(line, mode)
                    story.append(Paragraph(masked_log, log_style))
                    continue

                # Regular paragraph text
                para_buf.append(line)

            flush_para()

    # ── Build PDF ─────────────────────────────────────────────
    doc = SimpleDocTemplate(
        output_path,
        pagesize=A4,
        leftMargin=20 * mm, rightMargin=20 * mm,
        topMargin=22 * mm,  bottomMargin=22 * mm,
        title="PII Masked Document",
    )
    doc.build(story)

    return {
        "pages_processed": num_pages,
        "entities_found":  total_ents,
        "output_path":     output_path,
        "status":          "success",
    }


def _is_raw_table_line(line: str, cell_values: set) -> bool:
    """True if line is a raw data row from a table (skip in text pass)."""
    if not cell_values:
        return False
    parts = re.split(r'\s{2,}|\t', line.strip())
    if len(parts) >= 3:
        hits = sum(1 for p in parts if p.strip() in cell_values)
        if hits >= 2:
            return True
    return False


# ─────────────────────────────────────────────────────────────
# TXT PROCESSOR
# ─────────────────────────────────────────────────────────────

def process_txt(input_path: str,
                output_path: str,
                mode: str = "mask") -> Dict:
    """Read TXT, mask PII line by line, preserve structure."""
    with open(input_path, 'r', encoding='utf-8', errors='replace') as f:
        lines = f.readlines()

    masked_lines = []
    total_ents   = 0

    for line in lines:
        raw = line.rstrip('\n')
        if not raw.strip():
            masked_lines.append('\n')
            continue
        if _is_log_line(raw):
            masked = _mask_log_line(raw, mode)
            total_ents += len(_detector.detect_all(raw))
        else:
            ents = _detector.detect_all(raw)
            total_ents += len(ents)
            masked, _ = _masker.mask(raw, ents, mode=mode)
        masked_lines.append(masked + '\n')

    with open(output_path, 'w', encoding='utf-8') as f:
        f.writelines(masked_lines)

    return {
        "lines_processed": len(lines),
        "entities_found":  total_ents,
        "output_path":     output_path,
        "status":          "success",
    }


# ─────────────────────────────────────────────────────────────
# CSV PROCESSOR
# ─────────────────────────────────────────────────────────────

def process_csv(input_path: str,
                output_path: str,
                mode: str = "mask") -> Dict:
    """Read CSV, mask PII per cell using column-header hints."""
    with open(input_path, 'r', encoding='utf-8',
              errors='replace', newline='') as f:
        rows = list(csv.reader(f))

    if not rows:
        return {"error": "Empty CSV", "status": "error"}

    headers   = rows[0]
    col_types = [_get_col_type(h) for h in headers]
    out_rows  = [headers]
    total_ents = 0

    for row in rows[1:]:
        masked_row = []
        for ci, cell in enumerate(row):
            cv    = str(cell or '').strip()
            ftype = col_types[ci] if ci < len(col_types) else None
            if not cv:
                masked_row.append('')
                continue
            ents       = _detector.detect_all(cv)
            total_ents += len(ents)
            masked_row.append(_mask_cell(cv, ftype, mode))
        out_rows.append(masked_row)

    with open(output_path, 'w', encoding='utf-8', newline='') as f:
        csv.writer(f).writerows(out_rows)

    return {
        "rows_processed": len(rows) - 1,
        "entities_found": total_ents,
        "output_path":    output_path,
        "status":         "success",
    }


# ─────────────────────────────────────────────────────────────
# JSON PROCESSOR
# ─────────────────────────────────────────────────────────────

def process_json(input_path: str,
                 output_path: str,
                 mode: str = "mask") -> Dict:
    """Recursively mask PII in JSON string values. Preserves structure."""
    with open(input_path, 'r', encoding='utf-8') as f:
        data = json.load(f)

    total_ents = [0]

    def _walk(v: Any) -> Any:
        if isinstance(v, str):
            ents = _detector.detect_all(v)
            total_ents[0] += len(ents)
            if ents:
                out, _ = _masker.mask(v, ents, mode=mode)
                return out
            return v
        elif isinstance(v, dict):
            return {k: _walk(val) for k, val in v.items()}
        elif isinstance(v, list):
            return [_walk(item) for item in v]
        return v

    with open(output_path, 'w', encoding='utf-8') as f:
        json.dump(_walk(data), f, indent=2, ensure_ascii=False)

    return {
        "entities_found": total_ents[0],
        "output_path":    output_path,
        "status":         "success",
    }


# ─────────────────────────────────────────────────────────────
# SQL PROCESSOR
# ─────────────────────────────────────────────────────────────

def process_sql(input_path: str,
                output_path: str,
                mode: str = "mask") -> Dict:
    """
    Mask PII in SQL dump VALUES(...) strings.
    Preserves SQL syntax — only string literal values are changed.
    """
    with open(input_path, 'r', encoding='utf-8', errors='replace') as f:
        lines = f.readlines()

    out_lines  = []
    total_ents = 0
    last_cols: List[str] = []

    for line in lines:
        raw = line.rstrip('\n')

        # Capture column names from INSERT INTO table (col1, col2, ...)
        col_match = re.match(
            r'INSERT\s+INTO\s+\w+\s*\(([^)]+)\)\s*VALUES',
            raw.strip(), re.IGNORECASE)
        if col_match:
            last_cols = [c.strip().strip('`"[]')
                         for c in col_match.group(1).split(',')]

        # Mask string values in VALUES(...)
        if re.search(r'VALUES\s*\(', raw, re.IGNORECASE):
            col_idx = [0]
            _total  = [total_ents]   # mutable cell for closure

            def _repl(m):
                val = m.group(1)
                ci  = col_idx[0]
                col_idx[0] += 1
                if not val.strip():
                    return f"'{val}'"
                ftype  = (_get_col_type(last_cols[ci])
                          if ci < len(last_cols) else None)
                ents   = _detector.detect_all(val)
                _total[0] += len(ents)
                masked = _mask_cell(val, ftype, mode)
                return f"'{masked}'"

            raw = re.sub(r"'([^']*)'", _repl, raw)
            total_ents = _total[0]

        out_lines.append(raw + '\n')

    with open(output_path, 'w', encoding='utf-8') as f:
        f.writelines(out_lines)

    return {
        "entities_found": total_ents,
        "output_path":    output_path,
        "status":         "success",
    }


# ─────────────────────────────────────────────────────────────
# DOCX PROCESSOR
# ─────────────────────────────────────────────────────────────

def process_docx(input_path: str,
                 output_path: str,
                 mode: str = "mask") -> Dict:
    """
    Mask PII in DOCX paragraphs and tables.
    Preserves all styles, formatting, and document structure.
    """
    try:
        from docx import Document
    except ImportError:
        return {"error": "Run: pip install python-docx", "status": "error"}

    doc        = Document(input_path)
    total_ents = 0

    # ── Paragraphs ───────────────────────────────────────────
    for para in doc.paragraphs:
        if not para.text.strip():
            continue
        ents = _detector.detect_all(para.text)
        total_ents += len(ents)
        if not ents:
            continue
        masked, _ = _masker.mask(para.text, ents, mode=mode)
        if para.runs:
            para.runs[0].text = masked
            for run in para.runs[1:]:
                run.text = ''

    # ── Tables ───────────────────────────────────────────────
    for table in doc.tables:
        col_types = []
        if table.rows:
            col_types = [_get_col_type(c.text)
                         for c in table.rows[0].cells]

        for ri, row in enumerate(table.rows):
            for ci, cell in enumerate(row.cells):
                cv    = cell.text.strip()
                ftype = col_types[ci] if ci < len(col_types) else None
                if not cv or ri == 0:
                    continue
                ents = _detector.detect_all(cv)
                total_ents += len(ents)
                if ents or ftype:
                    masked = _mask_cell(cv, ftype, mode)
                    if cell.paragraphs and cell.paragraphs[0].runs:
                        cell.paragraphs[0].runs[0].text = masked
                        for r in cell.paragraphs[0].runs[1:]:
                            r.text = ''
                    elif cell.paragraphs:
                        for p in cell.paragraphs:
                            p.clear()
                        cell.paragraphs[0].add_run(masked)

    doc.save(output_path)

    return {
        "entities_found": total_ents,
        "output_path":    output_path,
        "status":         "success",
    }


# ─────────────────────────────────────────────────────────────
# XLSX PROCESSOR
# ─────────────────────────────────────────────────────────────

def process_xlsx(input_path: str, output_path: str, mode: str = "mask") -> Dict:
    """Process XLSX files — mask PII in every cell across all sheets."""
    try:
        import openpyxl
        wb = openpyxl.load_workbook(input_path)
        total_entities = 0
        for sheet in wb.worksheets:
            # Detect headers from row 1 for column-aware masking
            headers = {}
            first_row = next(sheet.iter_rows(min_row=1, max_row=1), [])
            for ci, cell in enumerate(first_row, start=1):
                h = str(cell.value or "").lower().strip()
                col_type = _get_col_type(h)
                if col_type:
                    headers[ci] = col_type

            for ri, row in enumerate(sheet.iter_rows(), start=1):
                for cell in row:
                    v = str(cell.value or "").strip()
                    if not v or cell.value is None:
                        continue
                    col_type = headers.get(cell.column) if ri > 1 else None
                    masked = _mask_cell(v, col_type, mode)
                    if masked != v:
                        cell.value = masked
                        total_entities += 1

        wb.save(output_path)
        return {
            "status":         "success",
            "entities_found": total_entities,
            "output_path":    output_path,
        }
    except ImportError:
        return {"status": "error", "error": "openpyxl not installed"}
    except Exception as e:
        return {"status": "error", "error": str(e)}


# ─────────────────────────────────────────────────────────────
# UNIFIED ENTRY POINT
# ─────────────────────────────────────────────────────────────

SUPPORTED_FORMATS = {
    '.pdf':  process_pdf,
    '.txt':  process_txt,
    '.csv':  process_csv,
    '.json': process_json,
    '.sql':  process_sql,
    '.docx': process_docx,
    '.xlsx': process_xlsx,
    '.xls':  process_xlsx,
}


def process_file(input_path: str,
                 output_path: str = None,
                 mode: str = "mask") -> Dict:
    """
    Auto-detect file format and process PII masking.

    Args:
        input_path  : path to input file
        output_path : output path (auto-generated if None)
        mode        : "redact" | "mask" | "tokenize"

    Returns: {status, entities_found, output_path, error}
    """
    ext = Path(str(input_path)).suffix.lower()
    if ext not in SUPPORTED_FORMATS:
        return {"error": f"Unsupported: {ext}. "
                         f"Supported: {', '.join(SUPPORTED_FORMATS)}",
                "status": "error"}

    if output_path is None:
        stem        = Path(input_path).stem
        output_path = str(Path(input_path).parent /
                          f"{stem}_masked{ext}")

    try:
        return SUPPORTED_FORMATS[ext](input_path, output_path, mode)
    except Exception as e:
        import traceback
        return {"error": str(e),
                "traceback": traceback.format_exc(),
                "status": "error"}


def process_file_bytes(file_bytes: bytes,
                       filename: str,
                       mode: str = "mask") -> Tuple[bytes, Dict]:
    """
    Process file from bytes — for Streamlit st.file_uploader.

    Usage in app.py:
        uploaded = st.file_uploader("Upload file")
        if uploaded:
            masked_bytes, stats = process_file_bytes(
                uploaded.read(), uploaded.name, mode="mask")
            st.download_button("Download masked file",
                               masked_bytes,
                               file_name=f"masked_{uploaded.name}")
    """
    import tempfile

    ext = Path(filename).suffix.lower()
    if ext not in SUPPORTED_FORMATS:
        return file_bytes, {"error": f"Unsupported: {ext}",
                            "status": "error"}

    with tempfile.NamedTemporaryFile(suffix=ext, delete=False) as fi:
        fi.write(file_bytes)
        in_path = fi.name

    with tempfile.NamedTemporaryFile(suffix=ext, delete=False) as fo:
        out_path = fo.name

    try:
        stats = process_file(in_path, out_path, mode)
        if stats.get("status") == "error":
            return file_bytes, stats
        with open(out_path, 'rb') as f:
            return f.read(), stats
    finally:
        for p in (in_path, out_path):
            try:
                os.unlink(p)
            except Exception:
                pass


# ─────────────────────────────────────────────────────────────
# FileProcessor CLASS  — app.py compatible wrapper
# Usage: from parsers.file_processor import FileProcessor
# ─────────────────────────────────────────────────────────────

class FileProcessor:
    """
    Class wrapper around the functional file processing API.
    Imported by app.py as:
        from parsers.file_processor import FileProcessor
        fp = FileProcessor()

    Supports: PDF, DOCX, TXT, CSV, JSON, SQL
    Modes:    "mask" | "redact" | "tokenize"
    """

    SUPPORTED = list(SUPPORTED_FORMATS.keys())   # ['.pdf', '.txt', ...]

    def __init__(self, mode: str = "mask"):
        self.mode = mode

    # ── Primary API ──────────────────────────────────────────

    def process(self,
                input_path: str,
                output_path: str = None,
                mode: str = None) -> Dict:
        """
        Process a file by path.

        Args:
            input_path  : path to source file
            output_path : destination path (auto-generated if None)
            mode        : override instance mode if provided

        Returns:
            {status, entities_found, output_path, error}
        """
        return process_file(
            input_path,
            output_path,
            mode or self.mode,
        )

    def process_bytes(self,
                      file_bytes: bytes,
                      filename: str,
                      mode: str = None) -> Tuple[bytes, Dict]:
        """
        Process a file from raw bytes (Streamlit st.file_uploader).

        Args:
            file_bytes : raw file content
            filename   : original filename (used to detect extension)
            mode       : override instance mode if provided

        Returns:
            (masked_bytes, stats_dict)

        Example in app.py:
            fp = FileProcessor(mode="mask")
            uploaded = st.file_uploader("Upload")
            if uploaded:
                out_bytes, stats = fp.process_bytes(
                    uploaded.read(), uploaded.name)
                st.download_button("Download",
                                   out_bytes,
                                   file_name=f"masked_{uploaded.name}")
        """
        return process_file_bytes(
            file_bytes,
            filename,
            mode or self.mode,
        )

    # ── Format-specific shortcuts ────────────────────────────

    def process_pdf(self, input_path: str,
                    output_path: str = None) -> Dict:
        return process_pdf(input_path,
                           output_path or _auto_out(input_path),
                           self.mode)

    def process_docx(self, input_path: str,
                     output_path: str = None) -> Dict:
        return process_docx(input_path,
                            output_path or _auto_out(input_path),
                            self.mode)

    def process_txt(self, input_path: str,
                    output_path: str = None) -> Dict:
        return process_txt(input_path,
                           output_path or _auto_out(input_path),
                           self.mode)

    def process_csv(self, input_path: str,
                    output_path: str = None) -> Dict:
        return process_csv(input_path,
                           output_path or _auto_out(input_path),
                           self.mode)

    def process_json(self, input_path: str,
                     output_path: str = None) -> Dict:
        return process_json(input_path,
                            output_path or _auto_out(input_path),
                            self.mode)

    def process_sql(self, input_path: str,
                    output_path: str = None) -> Dict:
        return process_sql(input_path,
                           output_path or _auto_out(input_path),
                           self.mode)

    # ── extract() — called by app.py line 289 ────────────────
    def extract(self,
                file_bytes: bytes,
                file_ext:   str,
                filename:   str = "") -> Tuple[str, Dict]:
        """
        Extract raw text from file bytes WITHOUT masking.
        Used by app.py to get text first, then detect separately.

        Args:
            file_bytes : raw file content (from st.file_uploader)
            file_ext   : extension string e.g. ".pdf", "pdf", ".csv"
            filename   : original filename (for metadata)

        Returns:
            (raw_text, metadata)
            metadata = {filename, file_ext, pages, tables, rows, ...}
        """
        import tempfile

        # Normalise extension — coerce bytes→str defensively
        if isinstance(file_ext, bytes):
            file_ext = file_ext.decode('utf-8', errors='replace')
        ext = str(file_ext).lower().strip()
        if not ext.startswith('.'):
            ext = '.' + ext

        if ext not in SUPPORTED_FORMATS:
            return "", {"error": f"Unsupported: {ext}", "status": "error"}

        # Write bytes to temp file for extraction
        with tempfile.NamedTemporaryFile(suffix=ext, delete=False) as f:
            f.write(file_bytes)
            tmp_path = f.name

        try:
            raw_text = ""
            metadata: Dict = {
                "filename": filename or f"file{ext}",
                "file_ext": ext,
                "status":   "success",
            }

            if ext == ".pdf":
                try:
                    import pdfplumber
                    pages_text = []
                    with pdfplumber.open(tmp_path) as pdf:
                        metadata["pages"] = len(pdf.pages)
                        for page in pdf.pages:
                            t = page.extract_text() or ""
                            pages_text.append(t)
                    raw_text = "\n".join(pages_text)
                except Exception as e:
                    metadata["error"] = str(e)

            elif ext == ".docx":
                try:
                    from docx import Document
                    doc   = Document(tmp_path)
                    lines = [p.text for p in doc.paragraphs]
                    for table in doc.tables:
                        for row in table.rows:
                            lines.append("\t".join(
                                c.text for c in row.cells))
                    raw_text = "\n".join(lines)
                    metadata["paragraphs"] = len(doc.paragraphs)
                    metadata["tables"]     = len(doc.tables)
                except Exception as e:
                    metadata["error"] = str(e)

            elif ext in (".txt",):
                raw_text = file_bytes.decode("utf-8", errors="replace")
                metadata["lines"] = raw_text.count("\n")

            elif ext == ".csv":
                import csv as _csv
                raw_text = file_bytes.decode("utf-8", errors="replace")
                rows     = list(_csv.reader(raw_text.splitlines()))
                metadata["rows"]    = len(rows)
                metadata["columns"] = len(rows[0]) if rows else 0

            elif ext == ".json":
                raw_text = file_bytes.decode("utf-8", errors="replace")
                try:
                    data = json.loads(raw_text)
                    metadata["keys"] = (list(data.keys())
                                        if isinstance(data, dict) else [])
                except Exception:
                    pass

            elif ext == ".sql":
                raw_text = file_bytes.decode("utf-8", errors="replace")
                metadata["statements"] = raw_text.upper().count("INSERT")

            metadata["char_count"] = len(raw_text)
            return raw_text, metadata

        finally:
            try:
                os.unlink(tmp_path)
            except Exception:
                pass

    # ── scan() — detect PII in text ──────────────────────────
    def scan(self, text: str) -> List[Dict]:
        """
        Detect PII entities in raw text.
        Returns list of entity dicts from PIIDetector.

        Usage in app.py:
            raw_text, meta = processor.extract(bytes, ext, name)
            entities = processor.scan(raw_text)
        """
        return _detector.detect_all(text)

    # ── mask_text() — mask a string directly ─────────────────
    def mask_text(self, text: str, mode: str = None) -> Tuple[str, List[Dict]]:
        """
        Detect and mask PII in a plain string.
        Returns: (masked_text, entities)
        """
        entities = _detector.detect_all(text)
        if not entities:
            return text, []
        masked, _ = PIIMasker().mask(text, entities, mode=mode or self.mode)
        return masked, entities

    # ── get_risk_score() ──────────────────────────────────────
    def get_risk_score(self, text: str,
                       entities: List[Dict] = None) -> float:
        """
        Return 0.0–1.0 risk score based on PII density.
        Higher = more PII relative to document length.
        """
        if entities is None:
            entities = _detector.detect_all(text)
        if not entities or not text:
            return 0.0
        pii_chars = sum(e["end"] - e["start"] for e in entities)
        return round(min(pii_chars / max(len(text), 1), 1.0), 4)

    # ── rebuild() — called by app.py line 320 ────────────────
    def rebuild(self,
                sanitized_text: str        = None,
                file_bytes:     bytes      = None,
                file_ext:       str        = None,
                filename:       str        = "",
                entities:       List[Dict] = None,
                mode:           str        = None,
                enabled_types:  List[str]  = None,
                raw_text:       str        = None,
                **kwargs) -> Tuple[bytes, str]:
        """
        Rebuild a masked output file.  Returns (output_bytes, ext).

        Matches app.py line 320-321 call signature exactly:
            output_bytes, output_ext = processor.rebuild(
                sanitized_text, file_bytes, file_ext,
                uploaded_file.name, all_entities
            )

        Args:
            sanitized_text : already-masked text (from masker.mask())
            file_bytes     : original file bytes (for format rebuilding)
            file_ext       : e.g. "pdf", ".pdf", or bytes b"pdf"
            filename       : original filename
            entities       : detected entities list
            mode           : "mask" | "redact" | "tokenize"
            enabled_types  : PII types to include (all if None)
            raw_text       : alias for sanitized_text (backwards compat)

        Returns:
            (output_bytes, output_extension_str)
        """
        import tempfile

        # Accept sanitized_text or raw_text (backwards compat)
        masked_text = sanitized_text or raw_text or ""

        # Handle case where file_bytes is actually the text (arg order swap)
        # Guard: if file_bytes looks like a string, swap args
        if isinstance(file_bytes, str) and isinstance(sanitized_text, (bytes, type(None))):
            file_bytes, masked_text = masked_text, file_bytes

        # Normalise extension — handle bytes, str, None
        if file_ext is None:
            # Try to infer from filename
            file_ext = Path(filename).suffix if filename else ".txt"
        if isinstance(file_ext, bytes):
            file_ext = file_ext.decode("utf-8", errors="replace")
        # Guard: if file_ext is very long it's actually file content, not ext
        if len(str(file_ext)) > 20:
            file_ext = Path(filename).suffix if filename else ".txt"
        ext = str(file_ext).lower().strip()
        if not ext.startswith("."):
            ext = "." + ext
        # Final sanity: must be a known extension
        if ext not in SUPPORTED_FORMATS:
            # Try extracting from filename
            fallback = Path(filename).suffix.lower() if filename else ""
            ext = fallback if fallback in SUPPORTED_FORMATS else ".txt"

        effective_mode = mode or self.mode

        # Filter entities by enabled_types
        if entities and enabled_types:
            entities = [e for e in entities
                        if e.get("type") in enabled_types]

        # If we have original file_bytes, do a full format-aware rebuild
        # (preserves PDF tables, DOCX styles, etc.)
        if file_bytes and isinstance(file_bytes, bytes) and len(file_bytes) > 0:
            with tempfile.NamedTemporaryFile(suffix=ext, delete=False) as fi:
                fi.write(file_bytes)
                in_path = fi.name
            with tempfile.NamedTemporaryFile(suffix=ext, delete=False) as fo:
                out_path = fo.name
            try:
                result = process_file(in_path, out_path, effective_mode)
                if result.get("status") != "error":
                    with open(out_path, "rb") as f:
                        return f.read(), ext
            except Exception:
                import traceback
                traceback.print_exc()
            finally:
                for p in (in_path, out_path):
                    try: os.unlink(p)
                    except Exception: pass

        # Fallback: return masked text as UTF-8 bytes
        out = (masked_text or "").encode("utf-8")
        return out, ext

    # ── get_summary() ─────────────────────────────────────────
    def get_summary(self, entities: List[Dict]) -> Dict[str, int]:
        """Count entities by type. Returns {"PHONE": 3, "EMAIL": 2, ...}"""
        summary: Dict[str, int] = {}
        for e in (entities or []):
            t = e.get("type", "UNKNOWN")
            summary[t] = summary.get(t, 0) + 1
        return summary

    # ── filter_entities() ─────────────────────────────────────
    def filter_entities(self,
                        entities:      List[Dict],
                        enabled_types: List[str]) -> List[Dict]:
        """Filter entities to only the requested PII types."""
        if not enabled_types:
            return entities
        return [e for e in entities if e.get("type") in enabled_types]

    def is_supported(self, filename: str) -> bool:
        """Return True if file extension is supported."""
        return Path(filename).suffix.lower() in SUPPORTED_FORMATS

    def supported_extensions(self) -> List[str]:
        return list(SUPPORTED_FORMATS.keys())


def _auto_out(input_path: str) -> str:
    """Generate output path: file.pdf → file_masked.pdf"""
    p = Path(input_path)
    return str(p.parent / f"{p.stem}_masked{p.suffix}")
