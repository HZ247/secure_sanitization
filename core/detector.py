"""
core/detector.py  —  PII Detection Engine  (v2 — High Accuracy + Paper Aligned)
=================================================================================
Paper: "A hybrid rule-based NLP and machine learning approach for
        PII detection and anonymization in financial documents"
        Mishra, Pagare & Sharma (2025) — Scientific Reports 15:22729

Paper equations implemented:
  Match(T,P)      = {(i,j) | T[i:j] = P}          Eq.(1)
  Annotation(T,P) = {(i,j,Type)}                   Eq.(2)
  L               = j − i                          Eq.(3)
  A               = {(ik,jk,Typek) | k=1..N}       Eq.(4)
  P(X)            = M(X)                           Detection
  TP=|A∩P|, FP=|P−A|, FN=|A−P|                    Evaluation

Paper's 8 core entity labels (Table 2):
  NAME, EMAIL, PHONE, ADDRESS, SSN, CREDIT_CARD, COMPANY, URL

Note on internal type names:
  detector uses PERSON  → masker maps to NAME (paper label)
  detector uses CARD    → masker maps to CREDIT_CARD (paper label)
  This is intentional — PERSON distinguishes NER detections
  from context-rule NAME detections during merge.

Detection Layers (paper Fig.4 + Fig.6):
  Layer 1  — Regex           (paper §"rule-based NLP")
  Layer 1b — Fuzzy/OCR       (handles PDF extraction artifacts)
  Layer 2  — spaCy NER       (paper §"NER model")
             + Indian NER heuristic
  Layer 3  — Context Rules   (paper §"hybrid rule-based NLP")
  Post     — Confidence scoring + Validation + Threshold filter
"""

import re
import unicodedata
from typing import List, Dict, Tuple, Optional

CONFIDENCE_THRESHOLD = 0.60

# ============================================================
# IMPROVEMENT 6 — PRE-PROCESSOR
# Paper: "Data Preprocessing" — normalize before detection
# ============================================================
def normalize_text(text: str) -> str:
    text = unicodedata.normalize("NFKC", text)
    # Spaced-out digits from bad PDF extraction: "4 8 2 1 7 3 9 1 6 6 2 5"
    text = re.sub(
        r'(?<!\d)(\d)\s(\d)\s(\d)\s(\d)\s+(\d)\s(\d)\s(\d)\s(\d)\s+(\d)\s(\d)\s(\d)\s(\d)(?!\d)',
        r'\1\2\3\4 \5\6\7\8 \9\10\11\12', text
    )
    # Hyphenated line breaks: "num-\nber" -> "number"
    text = re.sub(r'-\n(\w)', r'\1', text)
    # Phone separators: "+91.98765.11234" -> "+91 98765 11234"
    text = re.sub(r'(\+91|0091)[\.\-](\d)', r'\1 \2', text)
    # Collapse multiple spaces/tabs
    text = re.sub(r'[ \t]{2,}', ' ', text)
    return text

# ============================================================
# IMPROVEMENT 7 — OCR NORMALIZER
# Paper: handles "minor random noise" from PDF extraction
# ============================================================
_OCR_MAP = str.maketrans("OolISZB", "0011528")
def _ocr_normalize(text: str) -> str:
    return text.translate(_OCR_MAP)

# ============================================================
# IMPROVEMENT 1 — EXTENDED REGEX PATTERNS
# Paper §"rule-based NLP" — pattern-based detection layer.
# ORDER MATTERS:
#   CARD before AADHAAR: 16-digit card matches 12-digit Aadhaar
#   EMAIL before UPI: both have @ but different domains
#   SSN before generic digit patterns
# ============================================================
REGEX_RULES = [
    # ── Paper label: CREDIT_CARD (as CARD internally) ──
    # Financial first — claim digit spans before ID patterns
    ("CARD",     r'\b(?:\d{4}[\s\-]){3}\d{4}\b',                                         0.95, "financial"),
    ("CARD",     r'\b\d{16}\b',                                                           0.80, "financial"),
    ("CARD",     r'\b3[47]\d{2}[\s\-]?\d{6}[\s\-]?\d{5}\b',                             0.90, "financial"),

    # ── Indian Government IDs ──
    ("AADHAAR",  r'\b\d{4}[\s\-]?\d{4}[\s\-]?\d{4}\b',                                   0.90, "ids"),
    ("AADHAAR",  r'(?:Aadhaar|UID|UIDAI)[\s:#\-]*(\d{4}[\s\-]?\d{4}[\s\-]?\d{4})',       0.98, "ids"),
    ("PAN",      r'\b[A-Z]{5}\d{4}[A-Z]\b',                                               0.97, "ids"),
    ("PASSPORT", r'\b[A-PR-WYa-pr-wy]\d{7}\b',                                            0.82, "ids"),
    ("VOTER_ID", r'\b[A-Z]{3}\d{7}\b',                                                    0.80, "ids"),
    ("DL",       r'\b[A-Z]{2}[\s\-]?\d{2}[\s\-]?\d{4}[\s\-]?\d{7}\b',                   0.85, "ids"),
    ("GST",      r'\b\d{2}[A-Z]{5}\d{4}[A-Z][1-9A-Z]Z[0-9A-Z]\b',                       0.96, "ids"),

    # ── Paper label: PHONE ──
    ("PHONE",    r'(?:\+91|0091|91)?[\s\-]?[6-9]\d{9}\b',                                0.92, "contact"),
    ("PHONE",    r'\b0\d{2,4}[\s\-]\d{6,8}\b',                                           0.85, "contact"),
    ("PHONE",    r'\b\d{3}[\-\.]\d{3}[\-\.]\d{4}\b',                                     0.80, "contact"),

    # ── Paper label: EMAIL (before UPI — both use @) ──
    ("EMAIL",    r'\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,10}\b',             0.99, "contact"),
    ("UPI",      r'\b[\w.\-]+@(?:upi|paytm|ybl|okicici|okhdfcbank|oksbi|axl|ibl|'
                 r'allbank|barodampay|aubank|centralbank|cmsidfc|dbs|dlb|ezeepay|fbl|'
                 r'hdfcbank|hsbc|icici|idbi|idfc|indus|iob|jkb|jsb|karb|kmb|kotak|'
                 r'kvb|lvb|mahb|nsdl|okaxis|pnb|post|rbl|sbi|scb|syndicate|tjsb|uco|'
                 r'unionbank|utbi|utiitsl|vijb|yes)\b',                                   0.96, "contact"),

    # ── Financial (extended) ──
    ("CVV",      r'\bCVV[\s:#\-]*\d{3,4}\b',                                             0.97, "financial"),
    ("CVV",      r'\b(?:CVV2|CVC|CVC2|CSC)[\s:#\-]*\d{3,4}\b',                          0.97, "financial"),
    ("IFSC",     r'\b[A-Z]{4}0[A-Z0-9]{6}\b',                                            0.96, "financial"),
    # SWIFT: keyword-gated to prevent false matches on common words
    ("SWIFT",    r'(?:SWIFT|BIC|Wire|International\s+Transfer)[\s:#]+([A-Z]{4}[A-Z]{2}[A-Z0-9]{2}(?:[A-Z0-9]{3})?)', 0.92, "financial"),
    ("ACCOUNT",  r'(?:Bank\s+Account|Account\s+Numbers?|Account\s+No|A\/C|Acc\.?)[\s.:#No]*(\d{9,18})', 0.88, "financial"),

    # ── Paper label: URL ──
    ("URL",      r'https?://[^\s,;\"\'<>]+',                                               0.99, "other"),
    ("URL",      r'\bwww\.[A-Za-z0-9\-]+\.[A-Za-z]{2,}(?:/[^\s]*)?\b',                   0.90, "other"),

    # ── Network ──
    ("IP",       r'\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]\d|\d)\.){3}'
                 r'(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]\d|\d)\b',                            0.97, "other"),

    # ── Dates ──
    ("DOB",      r'\b(?:0?[1-9]|[12]\d|3[01])[\/\-\.](?:0?[1-9]|1[0-2])[\/\-\.]'
                 r'(?:19|20)\d{2}\b',                                                     0.72, "other"),
    ("DOB",      r'\b(?:0?[1-9]|[12]\d|3[01])\s+'
                 r'(?:Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|Jun(?:e)?|'
                 r'Jul(?:y)?|Aug(?:ust)?|Sep(?:tember)?|Oct(?:ober)?|Nov(?:ember)?|'
                 r'Dec(?:ember)?)\s+(?:19|20)\d{2}\b',                                   0.90, "other"),
    ("DOB",      r'\b(?:19|20)\d{2}\-(?:0[1-9]|1[0-2])\-(?:0[1-9]|[12]\d|3[01])\b',   0.85, "other"),
    ("PINCODE",  r'\b[1-9]\d{5}\b',                                                       0.65, "other"),
]

# ============================================================
# LAYER 3 — CONTEXT RULES
# Paper §"hybrid rule-based NLP" — keyword-anchored patterns.
# High confidence (0.94–0.99) when PII label keyword is present.
# e.g. "SSN: 123-45-6789" → 0.99 vs bare "123456789" → 0.72
# ============================================================
CONTEXT_RULES = [
    # ── Paper's 8 core labels ──
    ("PERSON",  r'(?:(?:Full\s+)?Name|Applicant|Patient|Employee|Customer|Nominee|'
                r'Guardian|Beneficiary|Account\s+Holder|Insured|Policyholder)'
                r'[\s:]+([A-Z][a-z]+(?:\s+[A-Z][a-z]+){1,3})',                           0.88, "names", 1),
    ("PERSON",  r'\bby\s+([A-Z][a-z]{1,20}(?:\s+[A-Z][a-z]{1,20}){1,2})\b',            0.82, "names", 1),
    ("ADDRESS", r'(?:Address|Residence|Permanent\s+Address|Current\s+Address|'
                r'Flat|House\s+No|Plot\s+No|Door\s+No|C/O|S/O|D/O|W/O)'
                r'[\s:,]+(.{10,120}(?:Road|Street|Nagar|Colony|Layout|Society|'
                r'Apartment|Tower|Block|Sector|Phase|Area|District|State|Pin|ZIP|\d{6}))', 0.80, "address", 1),
    ("DOB",     r'(?:DOB|Date\s+of\s+Birth|Birth\s+Date)[\s:]+(\d{1,2}[\/\-\.]\d{1,2}[\/\-\.]\d{2,4})', 0.94, "other", 1),
    ("AADHAAR", r'(?:Aadhaar|UID)[\s:#]+(\d{4}[\s\-]?\d{4}[\s\-]?\d{4})',               0.99, "ids", 1),
    ("PAN",     r'(?:PAN|Permanent\s+Account\s+No)[\s:#]+([A-Z]{5}\d{4}[A-Z])',          0.99, "ids", 1),
    ("PHONE",   r'(?:Phone|Mobile|Contact|Tel|Mob)[\s.:#]+(\+?91?[\s\-]?[6-9]\d{9})',    0.98, "contact", 1),
    ("EMAIL",   r'(?:Email|E-Mail|Mail)[\s.:#]+([A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,10})', 0.99, "contact", 1),
    ("IFSC",    r'(?:IFSC|Branch\s+Code)[\s:#]+([A-Z]{4}0[A-Z0-9]{6})',                  0.99, "financial", 1),
    ("ACCOUNT", r'(?:Bank\s+Account|Account\s+Numbers?|Account\s+No|A\/C|Acc)[\s:.#]*(\d{9,18})', 0.95, "financial", 1),
]

# ============================================================
# IMPROVEMENT 2 — CONFIDENCE SCORING
# Paper §"hybrid approach": keyword boosts + FP penalties
# Context window: ±80 chars around entity.
# Paper achieves Precision 94.7% via this balancing step.
# ============================================================
_BOOST_KEYWORDS = {
    # Paper's 8 core labels
    "NAME":     ["name", "applicant", "customer", "employee", "account holder"],
    "PERSON":   ["name", "applicant", "customer", "employee", "account holder"],
    "EMAIL":    ["email", "e-mail", "mail", "contact"],
    "PHONE":    ["phone", "mobile", "contact", "call", "whatsapp", "tel", "mob"],
    "ADDRESS":  ["address", "residence", "flat", "house", "plot", "door"],
    "SSN":      ["ssn", "social security", "tax id", "tin"],
    "CARD":     ["card", "credit", "debit", "visa", "master", "rupay"],
    "COMPANY":  ["company", "firm", "organisation", "vendor", "corp", "ltd", "inc"],
    "URL":      ["website", "portal", "visit", "link", "http", "www"],
    # Extended
    "AADHAAR":  ["aadhaar", "uid", "uidai", "unique identification"],
    "PAN":      ["pan", "permanent account", "income tax", "pan card"],
    "ACCOUNT":  ["account", "a/c", "acc no", "bank", "savings", "current"],
    "IFSC":     ["ifsc", "branch code", "bank code"],
    "DOB":      ["dob", "born", "birth", "date of birth", "age"],
    "PASSPORT": ["passport", "travel document"],
    "VOTER_ID": ["voter", "epic", "election"],
    "DL":       ["driving", "licence", "license", "dl no"],
    "GST":      ["gst", "gstin", "tax"],
    "IP":       ["ip", "address", "server", "host", "network"],
    "PINCODE":  ["pin", "pincode", "postal", "zip"],
}

def _calc_penalty(etype, val, before, after):
    """Return confidence penalty for likely false-positive matches."""
    ctx = before + after
    if etype == "ACCOUNT":
        kws = ["account", "a/c", "acc", "bank", "savings", "current"]
        return -0.35 if not any(k in ctx for k in kws) else 0.0
    if etype == "AADHAAR":
        # Penalize if near bank/account — likely account number, not Aadhaar
        acc_kws = ["account", "bank account", "a/c", "acct"]
        return -0.50 if any(k in before for k in acc_kws) else 0.0
    if etype == "DOB":
        kws = ["dob", "birth", "born", "date of birth", "age"]
        return -0.28 if not any(k in before for k in kws) else 0.0
    if etype == "IP":
        kws = ["version", "v.", "release", "update", "patch"]
        return -0.40 if any(k in ctx for k in kws) else 0.0
    if etype == "PHONE":
        return -0.50 if re.match(r'20\d{2}', re.sub(r'\D','',val)) else 0.0
    if etype == "PINCODE":
        kws = ["pin", "pincode", "postal", "zip", "area"]
        return -0.30 if not any(k in ctx for k in kws) else 0.0
    if etype in ("PASSPORT", "VOTER_ID"):
        kws = {"PASSPORT": ["passport","travel","visa"],
               "VOTER_ID": ["voter","epic","election","voterid"]}
        return -0.25 if not any(k in ctx for k in kws[etype]) else 0.0
    if etype == "CARD":
        digits = re.sub(r'\D','',val)
        kws = ["card","credit","debit","visa","master","rupay"]
        if re.match(r'^\d{16}$', digits) and not any(k in ctx for k in kws):
            return -0.25
    return 0.0

# ============================================================
# IMPROVEMENT 3 — VALIDATORS
# Paper §"hybrid approach" — format/checksum validation
# Luhn algorithm validates cards; format checks for PAN/Aadhaar
# ============================================================
def _luhn(number):
    """Luhn algorithm — paper's primary card FP reducer."""
    digits = [int(d) for d in re.sub(r'\D','',number)]
    if len(digits) < 13: return False
    total = 0
    for i,d in enumerate(reversed(digits)):
        if i % 2 == 1:
            d *= 2
            if d > 9: d -= 9
        total += d
    return total % 10 == 0

def _val_aadhaar(v):
    d = re.sub(r'\D','',v)
    if len(d) != 12: return False, -0.50
    if d[0] in ('0','1'): return False, -0.50
    if len(set(d)) == 1:  return False, -0.60
    return True, +0.04

def _val_pan(v):
    if not re.match(r'^[A-Z]{5}\d{4}[A-Z]$', v.upper()): return False, -0.60
    if v[3].upper() not in set('PCHABGJLFT'): return False, -0.40
    return True, +0.02

def _val_phone(v):
    d = re.sub(r'\D','',v)
    if d.startswith('91') and len(d)==12: d = d[2:]
    if d.startswith('0'): d = d[1:]
    if len(d) != 10: return False, -0.40
    if d[0] not in '6789': return False, -0.50
    if d in {'9876543210','9999999999','1234567890','0000000000','1111111111'}:
        return True, -0.20
    return True, +0.03

def _val_card(v):
    if not _luhn(v): return False, -0.55
    return True, +0.04

def _val_ifsc(v):
    if not re.match(r'^[A-Z]{4}0[A-Z0-9]{6}$', v.upper()): return False, -0.50
    known = {'HDFC','ICIC','SBIN','UTIB','KKBK','PUNB','BARB','CNRB','IOBA','UBIN',
             'IDIB','BKID','MAHB','VIJB','SIBL','LAVB','DCBL','RATN','FDRL','NKGS',
             'YESB','INDB','KARB','KVBL','COSB','ORBC','CORP','ANDB','ALLA','UCBA'}
    if v[:4] not in known: return True, -0.10
    return True, +0.03

_VALIDATORS = {
    'AADHAAR': _val_aadhaar, 'PAN': _val_pan, 'PHONE': _val_phone,
    'CARD':    _val_card,    'IFSC': _val_ifsc,
}

# ============================================================
# IMPROVEMENT 4 — INDIAN NER
# Paper §"NER model" — title+surname patterns for Indian names
# ============================================================
INDIAN_PREFIXES = {
    'Mr','Mrs','Ms','Miss','Dr','Prof','Er','Adv','CA','CS',
    'Shri','Smt','Kumari','Sri','Rev','Col','Brig','Maj','Capt','Lt',
}
INDIAN_SURNAMES = {
    'Kumar','Devi','Singh','Sharma','Patel','Shah','Mehta','Gupta','Rao',
    'Nair','Pillai','Iyer','Menon','Reddy','Joshi','Verma','Mishra','Tiwari',
    'Pandey','Jain','Agarwal','Banerjee','Chatterjee','Das','Bose','Roy',
    'Kaur','Gill','Malhotra','Kapoor','Khanna','Bhatia','Sinha','Chaudhary',
    'Dubey','Yadav','Tripathi','Shukla','Mukherjee','Ghosh','Sen','Chakraborty',
    'Biswas','Sarkar','Khan','Ansari','Sheikh','Siddiqui','Qureshi','Ali',
    'Naidu','Gowda','Hegde','Shetty','Rajan','Krishnan','Subramaniam',
    'Venkatesh','Natarajan','Swaminathan','Chandra','Prakash','Lal','Dev',
    'Rajput','Rathore','Thakur','Chauhan','Rawat','Negi','Bisht',
    # International surnames (paper includes diverse names in dataset)
    'Smith','Johnson','Williams','Brown','Jones','Garcia','Miller','Davis',
    'Wilson','Anderson','Taylor','Thomas','Jackson','White','Harris','Martin',
}

def _indian_name_heuristic(text):
    """
    Paper §"NER model" — detect names via:
      1. Title prefix + 1-3 capitalized words  (conf 0.90)
      2. First name(s) + known surname          (conf 0.85)
    """
    entities = []
    occupied = set()
    def add(start, end, value, conf):
        if any(i in occupied for i in range(start, end)): return
        if len(value.strip()) < 4: return
        entities.append({"type":"PERSON","value":value.strip(),"start":start,
                          "end":end,"confidence":conf,"cat":"names",
                          "layer":"indian_ner","masked":None})
        for i in range(start, end): occupied.add(i)
    # Pattern 1: Title + capitalized words
    title_pat = (r'\b(' + '|'.join(re.escape(p) for p in INDIAN_PREFIXES) +
                 r')\.?\s+([A-Z][a-z]{1,20}(?:\s+[A-Z][a-z]{1,20}){0,3})\b')
    for m in re.finditer(title_pat, text):
        add(m.start(), m.end(), m.group(0), 0.90)
    # Pattern 2: Known surname anchor
    sur_pat = (r'\b([A-Z][a-z]{1,20}(?:\s+[A-Z][a-z]{1,20})?)\s+(' +
               '|'.join(re.escape(s) for s in INDIAN_SURNAMES) + r')\b')
    for m in re.finditer(sur_pat, text):
        add(m.start(), m.end(), m.group(0), 0.85)
    return entities

def _load_spacy(trained_model_dir=None):
    """
    Load spaCy NER.
    Priority: trained model → en_core_web_lg → en_core_web_sm
    """
    try:
        import spacy
        from spacy.language import Language
        from spacy.tokens import Span
        if "indian_booster" not in Language.factories:
            @Language.component("indian_booster")
            def indian_booster(doc):
                new_ents = list(doc.ents)
                covered  = {i for e in doc.ents for i in range(e.start, e.end)}
                for tok in doc:
                    if tok.i in covered: continue
                    if tok.text.rstrip('.') in INDIAN_PREFIXES:
                        j = tok.i + 1
                        while (j < len(doc) and doc[j].text[0].isupper()
                               and len(doc[j].text) > 1 and not doc[j].is_punct):
                            j += 1
                            if j - tok.i > 5: break
                        if j > tok.i + 1:
                            new_ents.append(Span(doc, tok.i, j, label="PERSON"))
                            for k in range(tok.i, j): covered.add(k)
                doc.ents = spacy.util.filter_spans(new_ents)
                return doc

        # 1. Trained custom model first (paper's primary model)
        if trained_model_dir:
            try:
                nlp = spacy.load(trained_model_dir)
                if "indian_booster" not in nlp.pipe_names:
                    try: nlp.add_pipe("indian_booster", after="ner")
                    except Exception: pass
                print(f"[Detector] Loaded trained model → {trained_model_dir}")
                return nlp
            except Exception:
                print(f"[Detector] Trained model not found at {trained_model_dir}")

        # 2. Pretrained fallback
        try:    nlp = spacy.load("en_core_web_lg")
        except OSError:
            try: nlp = spacy.load("en_core_web_sm")
            except OSError:
                print("[Detector] spaCy model not found.")
                print("  Run: python -m spacy download en_core_web_lg")
                return None
        if "indian_booster" not in nlp.pipe_names:
            nlp.add_pipe("indian_booster", after="ner")
        return nlp
    except ImportError:
        print("[Detector] spaCy not installed. Run: pip install spacy")
        return None

# ============================================================
# IMPROVEMENT 5 — TABLE-AWARE COLUMN MAP
# Paper §"system architecture" — structured financial tables
# ============================================================
_COL_MAP = {
    "phone":"PHONE","mobile":"PHONE","contact":"PHONE","telephone":"PHONE","tel":"PHONE",
    "email":"EMAIL","e-mail":"EMAIL","mail":"EMAIL",
    "aadhaar":"AADHAAR","uid":"AADHAAR","aadhaar no":"AADHAAR",
    "pan":"PAN","pan no":"PAN",
    "name":"PERSON","full name":"PERSON","customer":"PERSON","applicant":"PERSON",
    "address":"ADDRESS","residence":"ADDRESS",
    "dob":"DOB","birth":"DOB","date of birth":"DOB",
    "account":"ACCOUNT","account no":"ACCOUNT","acc no":"ACCOUNT",
    "ifsc":"IFSC","branch code":"IFSC",
    "card":"CARD","card no":"CARD",
    "ssn":"SSN","social security":"SSN",
    "passport":"PASSPORT","voter":"VOTER_ID","ip":"IP",
    "pincode":"PINCODE","pin":"PINCODE","postal":"PINCODE",
    "gst":"GST","gstin":"GST","company":"COMPANY",
    "url":"URL","website":"URL",
}

# Log-line patterns — key=value format in system logs
LOG_PATTERNS = [
    ("PAN",      r'(?:account_pan|pan)[=:\s]+([A-Z]{5}\d{4}[A-Z])',          0.99, "ids",     1),
    ("PASSPORT", r'passport[=:\s]+([A-PR-WYa-pr-wy]\d{7})',                  0.99, "ids",     1),
    ("PERSON",   r'(?:user|name|customer)[=:\s]+([a-z][a-z_]{2,}(?:_[a-z]+)+)', 0.82, "names", 1),
    ("IP",       r'ip[=:\s]+(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})',     0.99, "other",   1),
    ("PHONE",    r'phone[=:\s]+(\+?91[\s-]?[6-9]\d{9})',                   0.99, "contact", 1),
    ("EMAIL",    r'email[=:\s]+([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,10})', 0.99, "contact", 1),
    ("AADHAAR",  r'aadhaar[=:\s]+(\d{4}[\s-]?\d{4}[\s-]?\d{4})',         0.99, "ids",     1),
]

# ============================================================
# MAIN DETECTOR CLASS
# Paper Fig.6 — complete detection workflow
# ============================================================
class PIIDetector:
    """
    3-Layer PII Detection Engine (paper methodology).

    Usage:
        # Pretrained spaCy only (no training needed):
        detector = PIIDetector()

        # With your trained custom model:
        detector = PIIDetector(trained_model_dir="pii_ner_model")

        entities = detector.detect_all("Call John at john@example.com")
    """

    def __init__(self, confidence_threshold: float = CONFIDENCE_THRESHOLD,
                 trained_model_dir: str = None):
        self._nlp              = None
        self.threshold         = confidence_threshold
        self._trained_model_dir = trained_model_dir

    def _get_nlp(self):
        if self._nlp is None:
            self._nlp = _load_spacy(self._trained_model_dir) or False
        return self._nlp if self._nlp is not False else None

    # ── IMPROVEMENT 2 — SCORING ──────────────────────────────
    def _score(self, entity, full_text):
        """
        Paper §"hybrid approach":
        Boost confidence if supporting keyword in ±80-char window.
        Apply penalty if context absent (reduces FP).
        """
        etype  = entity["type"]
        start  = entity["start"]
        end    = entity["end"]
        before = full_text[max(0,start-80):start].lower()
        after  = full_text[end:end+80].lower()
        score  = entity["confidence"]
        for kw in _BOOST_KEYWORDS.get(etype, []):
            if kw in before or kw in after:
                score = min(score + 0.06, 0.99)
                break
        score += _calc_penalty(etype, entity["value"], before, after)
        entity["confidence"] = round(min(max(score, 0.0), 0.99), 3)
        return entity

    # ── IMPROVEMENT 3 — VALIDATION ───────────────────────────
    def _validate(self, entity):
        """
        Format/checksum validation.
        Invalid Luhn → card confidence drops by 0.55.
        """
        etype = entity["type"]
        if etype in _VALIDATORS:
            valid, delta = _VALIDATORS[etype](entity["value"])
            entity["confidence"] = round(
                min(max(entity["confidence"] + delta, 0.0), 0.99), 3)
        return entity

    # ── LAYER 1 — REGEX ──────────────────────────────────────
    def detect_regex(self, text):
        """Layer 1: Rule-based regex. Paper Eq.(1): Match(T,P)."""
        return self._run_regex(text, fuzzy=False)

    # ── IMPROVEMENT 7 — FUZZY ────────────────────────────────
    def detect_fuzzy(self, text):
        """Layer 1b: OCR-tolerant pass (0.88× confidence)."""
        norm = _ocr_normalize(text)
        if norm == text: return []
        raw = self._run_regex(norm, fuzzy=True)
        for e in raw:
            e["value"]      = text[e["start"]:e["end"]]
            e["confidence"] = round(e["confidence"] * 0.88, 3)
            e["layer"]      = "fuzzy"
        return raw

    def _run_regex(self, text, fuzzy=False):
        """
        Run REGEX_RULES in order.
        Occupation set prevents overlapping matches.
        Paper Eq.(1): Match(T,P) = {(i,j) | T[i:j] = P}
        """
        entities = []
        occupied = set()
        for (etype, pattern, confidence, cat) in REGEX_RULES:
            for m in re.finditer(pattern, text, re.IGNORECASE):
                start, end = m.start(), m.end()
                # Use capture group 1 if present
                if m.lastindex and m.lastindex >= 1:
                    try:
                        start = m.start(1)
                        end   = m.end(1)
                    except IndexError:
                        pass
                value = text[start:end].strip()
                if not value: continue
                if any(i in occupied for i in range(start, end)): continue
                # Quick sanity guards
                if etype == "DOB"     and re.match(r'^\d{4}$', value): continue
                if etype == "PINCODE" and len(re.sub(r'\D','',value)) != 6: continue
                if etype == "PHONE"   and len(re.sub(r'\D','',value)) < 10: continue
                entities.append({
                    "type": etype, "value": value, "start": start, "end": end,
                    "confidence": confidence, "cat": cat,
                    "layer": "fuzzy" if fuzzy else "regex", "masked": None,
                })
                for i in range(start, end): occupied.add(i)
        return entities

    # ── LAYER 2 — NER ────────────────────────────────────────
    def detect_ner(self, text):
        """
        Layer 2: spaCy NER (trained or pretrained) +
                 Indian name heuristic.
        Paper Fig.4: Tokenization→Embedding→Classification→Output
        Maps spaCy labels to paper labels:
          PERSON → NAME, ORG → COMPANY, GPE/LOC → ADDRESS
        """
        entities = []
        nlp = self._get_nlp()
        if nlp:
            for chunk_start in range(0, len(text), 100_000):
                chunk = text[chunk_start:chunk_start+100_000]
                doc   = nlp(chunk)
                for ent in doc.ents:
                    abs_s = chunk_start + ent.start_char
                    abs_e = chunk_start + ent.end_char

                    # Paper label: NAME (as PERSON internally)
                    if ent.label_ == "PERSON" and len(ent.text.strip()) >= 4:
                        entities.append({
                            "type":"PERSON","value":ent.text.strip(),
                            "start":abs_s,"end":abs_e,
                            "confidence":0.85,"cat":"names",
                            "layer":"spacy","masked":None,
                        })
                    # Paper label: COMPANY
                    elif ent.label_ == "ORG":
                        entities.append({
                            "type":"COMPANY","value":ent.text.strip(),
                            "start":abs_s,"end":abs_e,
                            "confidence":0.78,"cat":"names",
                            "layer":"spacy","masked":None,
                        })
                    # Paper label: ADDRESS
                    elif ent.label_ in ("GPE","LOC","FAC"):
                        if re.search(r'\d|Road|Street|Nagar|Colony|Layout|Apartment|Block|Sector', ent.text):
                            entities.append({
                                "type":"ADDRESS","value":ent.text.strip(),
                                "start":abs_s,"end":abs_e,
                                "confidence":0.75,"cat":"address",
                                "layer":"spacy","masked":None,
                            })
        # Indian NER always runs (paper §"NER model")
        entities.extend(_indian_name_heuristic(text))
        return entities

    # ── LAYER 3 — CONTEXT ────────────────────────────────────
    def detect_context(self, text):
        """Layer 3: Keyword-anchored context rules."""
        entities = []
        for (etype, pattern, confidence, cat, group) in CONTEXT_RULES:
            for m in re.finditer(pattern, text, re.IGNORECASE):
                try:
                    value = m.group(group).strip()
                    start = m.start(group)
                    end   = m.end(group)
                    if len(value) > 1:
                        entities.append({
                            "type":etype,"value":value,"start":start,"end":end,
                            "confidence":confidence,"cat":cat,
                            "layer":"context","masked":None,
                        })
                except IndexError:
                    pass
        return entities

    # ── LOG LINE DETECTION ──────────────────────────────────
    def _detect_log(self, text):
        """Detect PII in key=value log lines."""
        entities = []
        for (etype, pattern, confidence, cat, group) in LOG_PATTERNS:
            for m in re.finditer(pattern, text, re.IGNORECASE):
                try:
                    value = m.group(group).strip()
                    start = m.start(group)
                    end   = m.end(group)
                    if len(value) > 1:
                        entities.append({
                            "type": etype, "value": value, "start": start, "end": end,
                            "confidence": confidence, "cat": cat,
                            "layer": "log_pattern", "masked": None,
                        })
                except IndexError:
                    pass
        return entities

    # ── MERGE ────────────────────────────────────────────────
    def merge_entities(self, *entity_lists):
        """
        Merge all layers — higher-confidence wins on overlaps.
        Sort: (start ASC, confidence DESC) → best match wins.
        """
        all_e = []
        for lst in entity_lists: all_e.extend(lst)
        if not all_e: return []
        all_e.sort(key=lambda e: (e["start"], -e["confidence"]))
        merged   = []
        occupied = set()
        for e in all_e:
            s, en = e["start"], e["end"]
            if any(i in occupied for i in range(s, en)): continue
            merged.append(e)
            for i in range(s, en): occupied.add(i)
        merged.sort(key=lambda e: e["start"])
        return merged

    # ── FULL PIPELINE (paper Fig.6) ──────────────────────────
    def detect_all(self, text, use_fuzzy=True, use_ner=True):
        """
        Full detection pipeline.  P(X) = M(X)  [paper detection eq.]

        Returns list of entity dicts sorted by start position.
        {type, value, start, end, confidence, cat, layer, masked}
        """
        clean = normalize_text(text)                          # Step 6: pre-process
        l1    = self.detect_regex(clean)                      # Layer 1: regex
        lf    = self.detect_fuzzy(text) if use_fuzzy else []  # Layer 1b: fuzzy
        l2    = self.detect_ner(clean)  if use_ner   else []  # Layer 2: NER
        l3    = self.detect_context(clean)                    # Layer 3: context
        ents  = self.merge_entities(l1, lf, l2, l3)           # merge all layers
        ents  = [self._score(e, clean) for e in ents]         # Step 2: score
        ents  = [self._validate(e)     for e in ents]         # Step 3: validate
        # Log-line patterns: score/validate only new log entities before merging
        ll = self._detect_log(clean)
        ll = [self._validate(self._score(e, clean)) for e in ll]
        ents = self.merge_entities(ents, ll)
        ents  = [e for e in ents if e["confidence"] >= self.threshold]
        return ents

    # ── IMPROVEMENT 5 — TABLE-AWARE ──────────────────────────
    def detect_table(self, table_rows):
        """
        Table-aware detection using column-header hints.
        Returns parallel table of detected PII types per cell.
        """
        if not table_rows or not table_rows[0]:
            return [[None]*len(r) for r in table_rows]
        headers = [str(h or '').lower().strip() for h in table_rows[0]]
        col_forced = {}
        for ci, hdr in enumerate(headers):
            for kw, ptype in _COL_MAP.items():
                if kw in hdr:
                    col_forced[ci] = ptype
                    break
        result = []
        for ri, row in enumerate(table_rows):
            row_types = []
            for ci, cell in enumerate(row):
                cs = str(cell or '').strip()
                if ri == 0:
                    row_types.append(None)
                elif ci in col_forced and cs:
                    row_types.append(col_forced[ci])
                else:
                    ents = self.detect_all(cs)
                    row_types.append(ents[0]["type"] if ents else None)
            result.append(row_types)
        return result

    # ── EVALUATION (paper §"Results and discussion") ─────────
    def evaluate(self, test_rows: List[Dict]) -> Dict:
        """
        Paper evaluation formulas:
          TP = |A ∩ P|   FP = |P − A|   FN = |A − P|
          Precision = TP / (TP + FP)
          Recall    = TP / (TP + FN)
          F1        = 2 * P * R / (P + R)
          Accuracy  = TP / (TP + FP + FN)
        """
        import json as _json
        total_tp = total_fp = total_fn = 0
        per_label = {lbl: {"tp":0,"fp":0,"fn":0}
                     for lbl in set(r[0] for r in REGEX_RULES)}

        for row in test_rows:
            text     = row.get("sentence","")
            true_raw = _json.loads(row.get("true_predictions","[]"))
            true_set = {(e[0],e[1],e[2]) for e in true_raw}
            pred_set = {(e["start"],e["end"],e["type"]) for e in self.detect_all(text)}
            tp = true_set & pred_set
            fp = pred_set - true_set
            fn = true_set - pred_set
            total_tp += len(tp)
            total_fp += len(fp)
            total_fn += len(fn)
            for s,e,lbl in tp:
                if lbl in per_label: per_label[lbl]["tp"] += 1
            for s,e,lbl in fp:
                if lbl in per_label: per_label[lbl]["fp"] += 1
            for s,e,lbl in fn:
                if lbl in per_label: per_label[lbl]["fn"] += 1

        def _m(tp, fp, fn):
            p = tp/(tp+fp) if (tp+fp)>0 else 0.0
            r = tp/(tp+fn) if (tp+fn)>0 else 0.0
            f = 2*p*r/(p+r) if (p+r)>0 else 0.0
            a = tp/(tp+fp+fn) if (tp+fp+fn)>0 else 0.0
            return round(p,4),round(r,4),round(f,4),round(a,4)

        prec,rec,f1,acc = _m(total_tp,total_fp,total_fn)
        print(f"\n{'='*55}\n EVALUATION  (paper §Results)\n{'='*55}")
        print(f"  Precision : {prec*100:.1f}%")
        print(f"  Recall    : {rec*100:.1f}%")
        print(f"  F1 Score  : {f1*100:.1f}%")
        print(f"  Accuracy  : {acc*100:.1f}%")
        print(f"  TP={total_tp}  FP={total_fp}  FN={total_fn}")
        result = {"overall":{"precision":prec,"recall":rec,"f1":f1,
                              "accuracy":acc,"TP":total_tp,"FP":total_fp,"FN":total_fn},
                  "per_label":{}}
        print(f"\n  {'Label':<15} {'Prec':>6} {'Rec':>6} {'F1':>6}")
        print("-"*45)
        for lbl,cnt in per_label.items():
            lp,lr,lf,_ = _m(cnt["tp"],cnt["fp"],cnt["fn"])
            result["per_label"][lbl] = {"precision":lp,"recall":lr,"f1":lf}
            if any(v>0 for v in cnt.values()):
                print(f"  {lbl:<15} {lp:>6.3f} {lr:>6.3f} {lf:>6.3f}")
        print("="*55+"\n")
        return result
