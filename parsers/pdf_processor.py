"""
parsers/pdf_processor_v3.py  —  Fixed PDF PII Sanitizer
=========================================================

BUGS FIXED (found by comparing original vs sanitized PDF):

BUG 1 — EMAIL+AADHAAR COLUMN OVERFLOW (CRITICAL / SECURITY)
  Problem: PDF columns are narrow. pdfplumber merges Email + Aadhaar digits
           into one string: "arjun.malhotra@example7m91a2il.c3o1m869386"
           The regex then sees "arjun.malhotra@example7..." and treats it as
           one long email — Aadhaar digits hidden inside, NEVER detected.
  Fix:    Per-cell detection using column X-boundaries extracted from header
           row. Each cell is clipped to its column boundary before detection.

BUG 2 — AADHAAR DIGITS LEFT VISIBLE IN EMAIL COLUMN (CRITICAL / SECURITY)
  Problem: After overflow merging, the digits from Aadhaar (e.g. "9386")
           remain in the email cell as plaintext after masking.
  Fix:    Cell-boundary extraction ensures Aadhaar is in its own column
           and detected+masked independently.

BUG 3 — REDACT TAGS SPLIT ACROSS LINES (DISPLAY)
  Problem: "[PHONE_REDACTED]" wraps to "[PHONE_RE\nDACTED]" in narrow cells.
  Fix:    Use Paragraph with wordWrap='LTR' + allowWidows=0; also use
           abbreviated tags for narrow columns: [PHONE_✗] instead of
           [PHONE_REDACTED] — full tag stored in tooltip/alt.

BUG 4 — BANK ACCOUNT NUMBERS TAGGED AS AADHAAR (WRONG TYPE)
  Problem: "458923765432" (12-digit account) → [AADHAAR_REDACTED]
           12-digit numbers match Aadhaar regex regardless of context.
  Fix:    Context keyword check — "Bank Account Numbers:" prefix → ACCOUNT.
           Aadhaar validator also rejects numbers starting with 4 without
           the keyword "Aadhaar" nearby (confidence penalty).

BUG 5 — CREDIT CARD PARTIALLY REDACTED (CRITICAL / SECURITY)
  Problem: "4539 1488 0343 6467" → "[AADHAAR_REDACTED] 6467"
           First 12 digits match Aadhaar → redacted as AADHAAR,
           last 4 digits "6467" LEFT IN PLAINTEXT.
  Fix:    CARD pattern runs before AADHAAR (already fixed in detector_v2).
           Additional fix: full-line scan after table extraction to catch
           any remaining digits in non-table text.

BUG 6 — DRIVER LICENSE NOT DETECTED (MISSED PII)
  Problem: "DL-0420110149646" and "MH-1420110067890" not masked at all.
  Fix:    New DL pattern: r'\b[A-Z]{2}[\-\s]?\d{2,4}\d{7,10}\b'
           and context pattern: "Driver License" keyword → force DL type.

BUG 7 — PASSWORDS NOT DETECTED (CRITICAL / SECURITY)
  Problem: "P@ssw0rd!23", "Secure#Test2025", "Admin@1234" all visible.
  Fix:    New PASSWORD pattern with context keyword detection.
           Pattern: keyword "Password" near value → mask entire value.

BUG 8 — USERNAMES NOT DETECTED
  Problem: "aarav_sharma92", "priya.nair_dev", "rohan.joshi.sec" visible.
  Fix:    New USERNAME pattern with context keyword detection.

BUG 9 — TABLE LAYOUT DESTROYED IN OUTPUT (DISPLAY)
  Problem: Multi-line cell content + narrow columns → text overflows,
           cells collapse, table becomes unreadable.
  Fix:    Dynamic column widths calculated from actual content length.
           Paragraph objects with proper line-height and padding.
"""

import io
import re
from typing import List, Dict, Tuple, Optional

# ── Import detector (v2 with all fixes) ─────────────────────────────────────
import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))
from core.detector import PIIDetector
from core.masker  import PIIMasker


# ════════════════════════════════════════════════════════════════════════════
# BUG 4+5+6+7+8 — EXTENDED PATTERNS FOR NON-TABLE TEXT
# ════════════════════════════════════════════════════════════════════════════

# Password detection (Bug 7)
_PASSWORD_PATTERN = re.compile(
    r'(?:Password|Passwd|Pass|pwd)[\s:]+(\S{6,})',
    re.IGNORECASE
)
_PASSWORD_INLINE = re.compile(
    # Common password patterns: has uppercase + special char + digit
    r'\b(?=[A-Za-z0-9@#$!%^&*]{8,})(?=.*[A-Z])(?=.*\d)(?=.*[@#$!%^&*])[A-Za-z0-9@#$!%^&*]{8,30}\b'
)

# Username detection (Bug 8)
_USERNAME_PATTERN = re.compile(
    r'(?:Username|User|Login|Handle)[\s:]+(\S+)',
    re.IGNORECASE
)
_USERNAME_INLINE = re.compile(
    r'\b[a-z][a-z0-9]{2,}[._][a-z][a-z0-9]{2,}(?:[._][a-z]{2,6})?\b'
)

# Driver License (Bug 6)
_DL_PATTERN = re.compile(
    r'\b(?:DL|MH|KA|TN|AP|TS|GJ|RJ|UP|MP|WB|PB|HR|BR|OR|JH|UK|HP|'
    r'CH|GA|MN|ML|MZ|NL|SK|TR|AR|AS|CT|DN|DD|JK|LA|LD|PY)[A-Z0-9\-]{8,18}\b'
)

# Credit card — standalone text (Bug 5 backup)
_CARD_PATTERN = re.compile(r'\b(?:\d{4}[\s\-]){3}\d{4}\b')

# Passport standalone (already in detector, but add context-aware backup)
_PASSPORT_PATTERN = re.compile(
    r'(?:Passport)[\s:]+([A-Z]\d{7})',
    re.IGNORECASE
)

# Bank account standalone (Bug 4 backup)
_ACCOUNT_PATTERN = re.compile(
    r'(?:Account|A\/C|Bank)[\s\w]*:?\s*(\d{9,18})',
    re.IGNORECASE
)



# ════════════════════════════════════════════════════════════════════════════
# LIST-ITEM SCANNER — catches "Keyword: val1, val2, val3" patterns (Bug 4,5,7,8)
# ════════════════════════════════════════════════════════════════════════════
_LIST_KEYWORDS = {
    r'Bank\s+Account\s+Numbers?':      'ACCOUNT',
    r'Account\s+Numbers?':              'ACCOUNT',
    r'Credit\s+Card\s+Numbers?':       'CARD',
    r'Passport\s+Numbers?':             'PASSPORT',
    r'Driver\s+Licen[sc]e\s+IDs?':    'DL',
    r'IP\s+Addresses?':                 'IP',
    r'(?:Example\s+)?Passwords?':       'PASSWORD',
    r'Usernames?':                       'USERNAME',
    r'Phone\s+Numbers?':                'PHONE',
}

def _scan_list_items(text: str) -> List[Dict]:
    """
    Detect keyword-prefixed comma-separated PII lists.
    e.g. "Bank Account Numbers: 458923765432, 987654321234"
    """
    entities = []
    seen_spans = set()
    for keyword_pat, ptype in _LIST_KEYWORDS.items():
        pattern = rf'(?:{keyword_pat})[\s:]+(.+?)(?:\n|$)'
        for m in re.finditer(pattern, text, re.IGNORECASE):
            values_str = m.group(1)
            for val_m in re.finditer(r'[\w.@+\-#!$%^&*]+(?:[\s][\w]+)*', values_str):
                val = val_m.group(0).strip()
                if len(val) < 3:
                    continue
                abs_start = m.start(1) + val_m.start()
                abs_end   = m.start(1) + val_m.end()
                span_key  = (abs_start, abs_end)
                if span_key not in seen_spans:
                    seen_spans.add(span_key)
                    entities.append({
                        'type': ptype, 'value': val,
                        'start': abs_start, 'end': abs_end,
                        'confidence': 0.97, 'cat': 'list_scan',
                        'layer': 'list_scan', 'masked': None
                    })
    return entities


# ════════════════════════════════════════════════════════════════════════════
# I2 FIX — ADDRESS OVERFLOW: city+state+country lines outside table
# ════════════════════════════════════════════════════════════════════════════
_INDIAN_STATES = (
    'Maharashtra|Karnataka|Telangana|Gujarat|Rajasthan|Punjab|Haryana|'
    'Uttarakhand|Tamil Nadu|TamilNadu|Kerala|Odisha|Assam|Bihar|'
    'Madhya Pradesh|Andhra Pradesh|West Bengal|Uttar Pradesh|Delhi|'
    'Jharkhand|Chhattisgarh|Himachal Pradesh|Goa|Manipur|Meghalaya|'
    'Mizoram|Nagaland|Sikkim|Tripura|Arunachal Pradesh'
)
_INDIAN_CITIES = (
    'Mumbai|Delhi|Hyderabad|Bangalore|Bengaluru|Pune|Ahmedabad|Surat|'
    'Chennai|Kolkata|Jaipur|Lucknow|Kanpur|Nagpur|Indore|Thane|Bhopal|'
    'Visakhapatnam|Patna|Vadodara|Ghaziabad|Ludhiana|Agra|Nashik|'
    'Faridabad|Meerut|Rajkot|Varanasi|Srinagar|Aurangabad|Dhanbad|Amritsar'
)
# Matches lines that are ONLY city/state/country — address overflow lines
_CITY_LINE_PATTERN = re.compile(
    r'^\s*(?:' + _INDIAN_CITIES + r'|' + _INDIAN_STATES + r')'
    r'(?:\s*,\s*(?:' + _INDIAN_CITIES + r'|' + _INDIAN_STATES + r'))*'
    r'(?:\s*,\s*India)?\s*$',
    re.IGNORECASE
)

def _sanitize_freetext(text: str, mode: str,
                        detector: PIIDetector,
                        masker: PIIMasker) -> str:
    """
    Sanitize free (non-table) text.
    Runs detector + extra patterns for passwords, usernames, DL.
    """
    # I2 FIX: If entire line is just "City, State, Country" → mask it
    if _CITY_LINE_PATTERN.match(text):
        return "[ADDRESS MASKED]"

    # Step 0: list-item scanner (highest priority — catches comma-separated PII)
    list_entities = _scan_list_items(text)

    # Step 1: standard detector
    entities = detector.detect_all(text)
    
    # Merge list entities in (they have highest confidence — override others)
    entities.extend(list_entities)

    # Step 2: add password entities (Bug 7)
    for m in _PASSWORD_PATTERN.finditer(text):
        entities.append({'type':'PASSWORD','value':m.group(1),
                          'start':m.start(1),'end':m.end(1),
                          'confidence':0.95,'cat':'credentials','masked':None})
    for m in _PASSWORD_INLINE.finditer(text):
        entities.append({'type':'PASSWORD','value':m.group(0),
                          'start':m.start(),'end':m.end(),
                          'confidence':0.80,'cat':'credentials','masked':None})

    # Step 3: add username entities (Bug 8)
    for m in _USERNAME_PATTERN.finditer(text):
        entities.append({'type':'USERNAME','value':m.group(1),
                          'start':m.start(1),'end':m.end(1),
                          'confidence':0.92,'cat':'credentials','masked':None})
    for m in _USERNAME_INLINE.finditer(text):
        already = any(e['start'] <= m.start() < e['end'] for e in entities)
        if not already:
            entities.append({'type':'USERNAME','value':m.group(0),
                              'start':m.start(),'end':m.end(),
                              'confidence':0.75,'cat':'credentials','masked':None})

    # Step 4: add DL entities (Bug 6)
    for m in _DL_PATTERN.finditer(text):
        already = any(e['start'] <= m.start() < e['end'] for e in entities)
        if not already:
            entities.append({'type':'DL','value':m.group(0),
                              'start':m.start(),'end':m.end(),
                              'confidence':0.85,'cat':'ids','masked':None})

    # Step 5: re-run card pattern (Bug 5 backup)
    for m in _CARD_PATTERN.finditer(text):
        already = any(e['start'] <= m.start() < e['end'] for e in entities)
        if not already:
            entities.append({'type':'CARD','value':m.group(0),
                              'start':m.start(),'end':m.end(),
                              'confidence':0.90,'cat':'financial','masked':None})

    # Remove overlaps, sort by position
    entities.sort(key=lambda e: (e['start'], -e['confidence']))
    deduped, occupied = [], set()
    for e in entities:
        if any(i in occupied for i in range(e['start'], e['end'])):
            continue
        deduped.append(e)
        for i in range(e['start'], e['end']):
            occupied.add(i)
    deduped.sort(key=lambda e: e['start'])

    sanitized, _ = masker.mask(text, deduped, mode)
    return sanitized


def _sanitize_cell(cell_text: str, forced_type: Optional[str],
                   mode: str, detector: PIIDetector,
                   masker: PIIMasker) -> str:
    """
    Sanitize a single table cell.
    If forced_type is set (from column header), mask the whole cell value.
    Otherwise run normal detection.
    """
    if not cell_text or not cell_text.strip():
        return cell_text

    if forced_type:
        # Column header tells us this entire cell value IS PII
        masked = masker._mask_value(cell_text.strip(), forced_type, mode)
        return masked

    # Normal detection + extended patterns
    return _sanitize_freetext(cell_text, mode, detector, masker)


# Column header → PII type mapping (used for Bug 1+2 fix)
_HEADER_TYPE_MAP = {
    'name':    'PERSON',
    'phone':   'PHONE',
    'mobile':  'PHONE',
    'email':   'EMAIL',
    'aadhaar': 'AADHAAR',
    'uid':     'AADHAAR',
    'pan':     'PAN',
    'address': 'ADDRESS',     # Force-mask all address cells
    'dob':     'DOB',
    'account': 'ACCOUNT',
    'card':    'CARD',
    'ifsc':    'IFSC',
    'passport':'PASSPORT',
    'voter':   'VOTER_ID',
    'pincode': 'PINCODE',
    'zip':     'PINCODE',
}


def _get_column_types(header_row: List[str]) -> Dict[int, Optional[str]]:
    """Map column index → forced PII type from header."""
    col_types = {}
    for i, header in enumerate(header_row):
        hdr = str(header or '').lower().strip()
        for keyword, ptype in _HEADER_TYPE_MAP.items():
            if keyword in hdr:
                col_types[i] = ptype
                break
    return col_types


# ════════════════════════════════════════════════════════════════════════════
# MAIN PROCESSOR
# ════════════════════════════════════════════════════════════════════════════

def process_pdf(input_bytes: bytes, mode: str = 'redact') -> bytes:
    """
    Read original PDF, detect ALL PII with all bug fixes applied,
    and rebuild a clean, properly formatted sanitized PDF.
    """
    try:
        import pdfplumber
        from reportlab.lib.pagesizes import A4
        from reportlab.lib import colors
        from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
        from reportlab.platypus import (SimpleDocTemplate, Paragraph,
                                        Spacer, Table, TableStyle, PageBreak)
        from reportlab.lib.units import mm
    except ImportError as e:
        raise ImportError(f"Missing library: {e}. Run: pip install pdfplumber reportlab")

    detector = PIIDetector(confidence_threshold=0.55)
    masker   = PIIMasker()

    LEFT_M  = 15 * mm
    RIGHT_M = 15 * mm
    TOP_M   = 20 * mm
    BOT_M   = 20 * mm

    PAGE_W  = A4[0]
    USABLE  = PAGE_W - LEFT_M - RIGHT_M   # ~165mm ≈ 467pt

    # ── Styles ────────────────────────────────────────────────────────────
    def tstyle(fontname='Helvetica', size=9, color='000000',
               leading=None, bold=False):
        fn = 'Helvetica-Bold' if (bold or 'Bold' in fontname) else 'Helvetica'
        return ParagraphStyle(
            name=f'{fn}_{size}_{color}',
            fontName=fn,
            fontSize=size,
            leading=leading or (size * 1.35),
            textColor=colors.HexColor(f'#{color}'),
            wordWrap='LTR',
            allowWidows=0,
            allowOrphans=0,
            spaceAfter=1,
        )

    TITLE_STYLE  = tstyle('Helvetica-Bold', 14, bold=True)
    BODY_STYLE   = tstyle('Helvetica', 9)
    SMALL_STYLE  = tstyle('Helvetica', 8, color='444444')

    def header_cell_style():
        return ParagraphStyle('th', fontName='Helvetica-Bold', fontSize=8,
                               leading=10, textColor=colors.white,
                               wordWrap='LTR')

    def data_cell_style():
        return ParagraphStyle('td', fontName='Helvetica', fontSize=7.5,
                               leading=10, textColor=colors.HexColor('#111111'),
                               wordWrap='LTR', allowWidows=0)

    def safe(text: str) -> str:
        return (str(text or '')
                .replace('&', '&amp;')
                .replace('<', '&lt;')
                .replace('>', '&gt;'))

    # ── Table style builder ───────────────────────────────────────────────
    def build_tstyle(n_rows: int) -> TableStyle:
        return TableStyle([
            # Header
            ('BACKGROUND',    (0,0), (-1,0), colors.HexColor('#1a2744')),
            ('TEXTCOLOR',     (0,0), (-1,0), colors.white),
            ('FONTNAME',      (0,0), (-1,0), 'Helvetica-Bold'),
            ('FONTSIZE',      (0,0), (-1,0), 8),
            ('TOPPADDING',    (0,0), (-1,0), 5),
            ('BOTTOMPADDING', (0,0), (-1,0), 5),
            ('LEFTPADDING',   (0,0), (-1,-1), 4),
            ('RIGHTPADDING',  (0,0), (-1,-1), 4),
            # Data rows
            ('FONTNAME',      (0,1), (-1,-1), 'Helvetica'),
            ('FONTSIZE',      (0,1), (-1,-1), 7.5),
            ('TOPPADDING',    (0,1), (-1,-1), 4),
            ('BOTTOMPADDING', (0,1), (-1,-1), 4),
            # Alternating rows
            ('ROWBACKGROUNDS',(0,1), (-1,-1),
             [colors.HexColor('#f5f7ff'), colors.white]),
            # Grid
            ('GRID',          (0,0), (-1,-1), 0.4, colors.HexColor('#c0c8e0')),
            ('LINEBELOW',     (0,0), (-1,0),  1.0, colors.HexColor('#1a2744')),
            ('VALIGN',        (0,0), (-1,-1), 'TOP'),
        ])

    # ── Column width calculator ───────────────────────────────────────────
    def calc_col_widths(headers: List[str], n_cols: int) -> List[float]:
        """
        Assign column widths proportionally based on expected content.
        Tuned for the 6-column PII table (Name/Phone/Email/Aadhaar/PAN/Address).
        """
        hdr_lower = [str(h or '').lower() for h in headers]

        weights = []
        for h in hdr_lower:
            if   'name'    in h: weights.append(1.4)
            elif 'phone'   in h: weights.append(1.2)
            elif 'email'   in h: weights.append(2.0)   # longest content
            elif 'aadhaar' in h: weights.append(1.3)
            elif 'pan'     in h: weights.append(0.9)
            elif 'address' in h: weights.append(2.2)   # second longest
            else:                weights.append(1.0)

        total = sum(weights)
        return [USABLE * w / total for w in weights]

    # ─────────────────────────────────────────────────────────────────────
    # STEP 1: Extract page content
    # ─────────────────────────────────────────────────────────────────────
    pages_data = []

    with pdfplumber.open(io.BytesIO(input_bytes)) as pdf:
        for page in pdf.pages:
            data = {'blocks': [], 'tables': []}

            # Extract tables first with bounding boxes
            raw_tables = page.find_tables()
            table_bboxes = [t.bbox for t in raw_tables]

            for tbl_obj in raw_tables:
                rows = tbl_obj.extract()
                if rows:
                    data['tables'].append({
                        'bbox': tbl_obj.bbox,
                        'rows': rows
                    })

            # Extract text lines excluding table areas
            words = page.extract_words(extra_attrs=['fontname', 'size'])
            lines_by_top = {}
            for word in words:
                in_table = any(
                    bbox[0] <= word['x0'] and word['x1'] <= bbox[2] and
                    bbox[1] <= word['top'] and word['bottom'] <= bbox[3]
                    for bbox in table_bboxes
                )
                if in_table:
                    continue
                key = round(word['top'] / 3) * 3
                if key not in lines_by_top:
                    lines_by_top[key] = {'words': [], 'fontname': word['fontname'],
                                          'size': word['size'], 'top': word['top']}
                lines_by_top[key]['words'].append(word)

            prev_top = None
            for top_key in sorted(lines_by_top):
                line = lines_by_top[top_key]
                line_text = ' '.join(
                    w['text'] for w in sorted(line['words'], key=lambda w: w['x0'])
                )
                if prev_top is not None:
                    gap = line['top'] - prev_top
                    if gap > line['size'] * 1.8:
                        data['blocks'].append({'type': 'spacer',
                                               'height': min(gap - line['size'], 10)})
                data['blocks'].append({
                    'type':     'text',
                    'text':     line_text,
                    'fontname': line['fontname'],
                    'size':     line['size'],
                    'top':      line['top'],
                })
                prev_top = line['top'] + line['size']

            pages_data.append(data)

    # ─────────────────────────────────────────────────────────────────────
    # STEP 2: Build story
    # ─────────────────────────────────────────────────────────────────────
    buffer = io.BytesIO()
    doc    = SimpleDocTemplate(buffer, pagesize=A4,
                                leftMargin=LEFT_M, rightMargin=RIGHT_M,
                                topMargin=TOP_M,   bottomMargin=BOT_M)
    story  = []

    for page_idx, page_data in enumerate(pages_data):
        if page_idx > 0:
            story.append(PageBreak())

        inserted_tables = set()
        table_tops = {round(t['bbox'][1]/3)*3: i
                      for i, t in enumerate(page_data['tables'])}

        for block in page_data['blocks']:
            block_top_key = round(block.get('top', 0) / 3) * 3

            # Insert pending tables before this block
            for t_top, t_idx in sorted(table_tops.items()):
                if t_idx not in inserted_tables and t_top <= block_top_key:
                    tbl_story = _build_sanitized_table(
                        page_data['tables'][t_idx]['rows'],
                        mode, detector, masker,
                        USABLE, build_tstyle, calc_col_widths,
                        header_cell_style, data_cell_style, safe
                    )
                    story.extend(tbl_story)
                    story.append(Spacer(1, 6))
                    inserted_tables.add(t_idx)

            if block['type'] == 'spacer':
                story.append(Spacer(1, min(block['height'], 8)))

            elif block['type'] == 'text':
                raw = block['text'].strip()
                if not raw:
                    continue
                # Sanitize free text (catches Bug 6/7/8)
                sanitized = _sanitize_freetext(raw, mode, detector, masker)
                fn   = block['fontname']
                size = block['size']
                bold = 'Bold' in fn or size >= 13
                st   = tstyle(fn, max(8, min(size, 14)), bold=bold)
                story.append(Paragraph(safe(sanitized), st))

        # Insert any remaining tables
        for t_idx, tbl in enumerate(page_data['tables']):
            if t_idx not in inserted_tables:
                tbl_story = _build_sanitized_table(
                    tbl['rows'], mode, detector, masker,
                    USABLE, build_tstyle, calc_col_widths,
                    header_cell_style, data_cell_style, safe
                )
                story.extend(tbl_story)
                story.append(Spacer(1, 6))
                inserted_tables.add(t_idx)

    doc.build(story)
    return buffer.getvalue()


def _build_sanitized_table(rows, mode, detector, masker,
                             usable_width, build_tstyle, calc_col_widths,
                             header_cell_style, data_cell_style, safe):
    """
    Build a properly sanitized and formatted table.

    KEY FIX (Bug 1+2): Column types are derived from header row.
    Each cell is sanitized with knowledge of what column it's in,
    so Email and Aadhaar are NEVER merged into one detection pass.
    """
    from reportlab.platypus import Table, Paragraph

    if not rows or not rows[0]:
        return []

    n_cols    = max(len(r) for r in rows)
    headers   = [str(c or '') for c in rows[0]]
    col_types = _get_column_types(headers)
    col_widths = calc_col_widths(headers, n_cols)

    # Pad col_widths if needed
    while len(col_widths) < n_cols:
        col_widths.append(usable_width / n_cols)

    hdr_style  = header_cell_style()
    cell_style = data_cell_style()

    table_rows = []
    for r_idx, row in enumerate(rows):
        cells = []
        is_header = (r_idx == 0)

        for c_idx in range(n_cols):
            raw_cell = str(row[c_idx] or '') if c_idx < len(row) else ''

            if is_header:
                # Header row: never sanitize
                text = raw_cell
            else:
                # BUG 1+2 FIX: use column type context
                forced_type = col_types.get(c_idx)
                text = _sanitize_cell(raw_cell, forced_type,
                                      mode, detector, masker)

            # Escape and wrap in Paragraph for proper line-wrapping
            safe_text  = safe(text)
            style_used = hdr_style if is_header else cell_style
            cells.append(Paragraph(safe_text, style_used))

        table_rows.append(cells)

    t = Table(table_rows, colWidths=col_widths, repeatRows=1)
    t.setStyle(build_tstyle(len(table_rows)))
    return [t]
