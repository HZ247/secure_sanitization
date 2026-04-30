"""
core/masker.py  —  PII Masking Engine  (v4 — Paper Aligned + Security Hardened)
================================================================================
Paper: "A hybrid rule-based NLP and machine learning approach for
        PII detection and anonymization in financial documents"
        Mishra, Pagare & Sharma (2025) — Scientific Reports 15:22729

Paper §"Anonymization of PII data in texts" — Fig.7 workflow:
  1. Load detected entities (positions from detector.py)
  2. Gather PII type + start/end position from predicted results
  3. Replace PII end→start (KEY: preserves earlier indices)
  4. Save anonymized document

Paper's PLACEHOLDER MAP (Fig.8–12 output examples):
  NAME        → [NAME REDACTED]
  EMAIL       → [EMAIL REDACTED]
  PHONE       → [PHONE NUMBER REDACTED]
  ADDRESS     → [ADDRESS REDACTED]
  SSN         → [SSN REDACTED]
  CREDIT_CARD → [CREDIT CARD REDACTED]
  COMPANY     → [COMPANY NAME REDACTED]
  URL         → [URL REDACTED]

Three masking modes (paper default = REDACT):
  REDACT   → [TYPE REDACTED]      Paper's primary method
  MASK     → Partial/full block   Security-hardened visual masking
  TOKENIZE → [TYPE_hash]          Deterministic reversible tokens

Security hardening (v5 rules):
  C1.  Aadhaar  — show last 4 digits (UIDAI standard: XXXX XXXX 0123)
  C2.  Phone    — show first 3 digits + mask remaining 7 (+91 987*******)
  C3.  PAN      — mask last 3 chars (first 2 letters visible)
  C4.  Email    — mask full domain, keep only first 2 chars of local
  C5.  IP       — mask all 4 octets
  C6.  DL       — mask all digits after state code
  C7.  Card     — show last 4 only (standard banking)
  C8.  Passport — mask all 7 digits after prefix letter
  C9.  Password — fully mask, never show prefix or suffix
  C10. Name     — NOT masked, full name always visible
  C11. Address  — masked ONLY if plot/house/flat number present;
                  city-only or landmark-only addresses kept as-is
  FP1. Whitelist — common English words never masked
  FP2. Whitelist — Indian state/city names never masked

Paper's end→start replacement is the CORE of this file.
All three modes use the same _replace_end_to_start() engine.
"""

import re
import hashlib
from typing import List, Dict, Tuple, Optional


# ─────────────────────────────────────────────────────────────
# PAPER'S PLACEHOLDER MAP  (Fig.8–12)
# These exact strings appear in the paper's output figures.
# Primary mode = REDACT uses these.
# ─────────────────────────────────────────────────────────────
REDACT_PLACEHOLDERS: Dict[str, str] = {
    # Paper's 8 core labels
    "NAME":        "[NAME REDACTED]",
    "EMAIL":       "[EMAIL REDACTED]",
    "PHONE":       "[PHONE NUMBER REDACTED]",
    "ADDRESS":     "[ADDRESS REDACTED]",
    "SSN":         "[SSN REDACTED]",
    "CREDIT_CARD": "[CREDIT CARD REDACTED]",
    "COMPANY":     "[COMPANY NAME REDACTED]",
    "URL":         "[URL REDACTED]",
    # Extended Indian labels — same pattern as paper
    "AADHAAR":     "[AADHAAR REDACTED]",
    "PAN":         "[PAN REDACTED]",
    "PASSPORT":    "[PASSPORT REDACTED]",
    "VOTER_ID":    "[VOTER ID REDACTED]",
    "DL":          "[DL REDACTED]",
    "GST":         "[GSTIN REDACTED]",
    "IFSC":        "[IFSC REDACTED]",
    "ACCOUNT":     "[ACCOUNT NUMBER REDACTED]",
    "UPI":         "[UPI ID REDACTED]",
    "CVV":         "[CVV REDACTED]",
    "SWIFT":       "[SWIFT CODE REDACTED]",
    "DOB":         "[DATE OF BIRTH REDACTED]",
    "IP":          "[IP ADDRESS REDACTED]",
    "PINCODE":     "[PINCODE REDACTED]",
    # detector.py uses PERSON/CARD as internal type names
    "PERSON":      "[NAME REDACTED]",
    "CARD":        "[CREDIT CARD REDACTED]",
}


# ─────────────────────────────────────────────────────────────
# FALSE-POSITIVE WHITELIST  (FP1 + FP2 from v3)
# Words that regex/NER may flag but should NEVER be masked.
# Paper §"Limitations": "ambiguous names like Rose, Grant cause
#   false positives" — whitelist is the practical fix.
# ─────────────────────────────────────────────────────────────
_WORD_WHITELIST = {
    # Common English words
    'security', 'document', 'contains', 'information', 'identifier',
    'randomly', 'individual', 'evaluate', 'identity', 'credentials',
    'examples', 'example', 'additional', 'synthetic', 'fictional',
    'personally', 'identifiable', 'sanitization', 'detection', 'systems',
    'generated', 'correspond', 'testing', 'masking', 'created', 'solely',
    'numbers', 'addresses', 'financial', 'network', 'categories',
    'including', 'whether', 'different',
    # Indian states
    'maharashtra', 'karnataka', 'telangana', 'rajasthan', 'gujarat',
    'punjab', 'haryana', 'uttarakhand', 'himachal', 'jharkhand',
    'chhattisgarh', 'uttarpradesh', 'madhyapradesh', 'andhra', 'pradesh',
    'westbengal', 'tamilnadu', 'kerala', 'odisha', 'assam', 'bihar',
    'manipur', 'meghalaya', 'mizoram', 'nagaland', 'sikkim', 'tripura',
    'arunachal', 'goa',
    # Indian cities
    'mumbai', 'delhi', 'bangalore', 'hyderabad', 'chennai', 'kolkata',
    'pune', 'ahmedabad', 'surat', 'jaipur', 'lucknow', 'kanpur', 'nagpur',
    'indore', 'thane', 'bhopal', 'visakhapatnam', 'patna', 'vadodara',
    'ghaziabad', 'ludhiana', 'agra', 'nashik', 'faridabad', 'meerut',
    'rajkot', 'varanasi', 'srinagar', 'aurangabad', 'dhanbad', 'amritsar',
    # Address words that are not PII themselves
    'road', 'street', 'nagar', 'colony', 'sector', 'phase', 'block',
    'tower', 'apartment', 'society', 'layout', 'district', 'state',
    'india', 'country',
}


def _is_whitelisted(value: str) -> bool:
    """
    Return True if value is a common word that should never be masked.
    Paper §"Limitations": false positives from ambiguous words.
    """
    return value.lower().strip() in _WORD_WHITELIST


# ─────────────────────────────────────────────────────────────
# MAIN MASKER CLASS
# ─────────────────────────────────────────────────────────────

class PIIMasker:
    """
    PII Masking / Redaction / Tokenization Engine.

    Implements paper's Fig.7 anonymization workflow exactly:
      - Collects all entity positions from detector output
      - Replaces END→START (preserves index validity)
      - Three modes: redact / mask / tokenize

    Usage:
        masker   = PIIMasker()
        entities = detector.detect_all(text)

        redacted  = masker.mask(text, entities, mode="redact")
        masked    = masker.mask(text, entities, mode="mask")
        tokenized, token_map = masker.mask(text, entities, mode="tokenize")
        original  = masker.unmask(tokenized)
    """

    def __init__(self):
        self._token_map:   Dict[str, str] = {}   # key → token
        self._reverse_map: Dict[str, str] = {}   # token → original

    # ── PUBLIC API ────────────────────────────────────────────

    def mask(self, text: str,
             entities: List[Dict],
             mode: str = "redact") -> Tuple[str, Dict]:
        """
        Main masking entry point.

        Paper §"Anonymization" — Fig.7 workflow:
          Step 1: Entities already detected (passed in)
          Step 2: Gather type + position
          Step 3: Replace end→start
          Step 4: Return anonymized text

        Args:
            text     : original text
            entities : output from PIIDetector.detect_all()
            mode     : "redact" | "mask" | "tokenize"

        Returns:
            (anonymized_text, token_map)
            token_map is populated only for mode="tokenize"
        """
        if not entities:
            return text, {}

        # Reset token maps for this call
        self._token_map   = {}
        self._reverse_map = {}

        # Build replacement function for chosen mode
        if mode == "redact":
            replacement_fn = self._replacement_redact
        elif mode == "mask":
            replacement_fn = self._replacement_mask
        elif mode == "tokenize":
            replacement_fn = self._replacement_tokenize
        else:
            replacement_fn = self._replacement_redact

        # Paper's core step: end→start replacement
        result = self._replace_end_to_start(text, entities, replacement_fn)

        return result, dict(self._token_map)

    def unmask(self, tokenized_text: str) -> str:
        """
        Reverse tokenize() — restores original PII values.
        Only works after mask(..., mode='tokenize') in same session.
        """
        result = tokenized_text
        # Sort longest tokens first — avoids partial replacements
        for token in sorted(self._reverse_map, key=len, reverse=True):
            result = result.replace(token, self._reverse_map[token])
        return result

    def get_token_map(self) -> Dict[str, str]:
        """Return current token → original value mapping."""
        return dict(self._reverse_map)

    # ── PAPER'S CORE ENGINE — END→START REPLACEMENT ──────────

    @staticmethod
    def _replace_end_to_start(text: str,
                               entities: List[Dict],
                               replacement_fn) -> str:
        """
        Paper §"Anonymization" — KEY implementation detail:

          "replacement is carefully conducted from the END of
           the text toward the beginning, making sure that each
           found entity is anonymized correctly"

        Why end→start? Replacing earlier positions first would
        shift all subsequent character indices, causing wrong
        replacements. End→start avoids this entirely.

        Paper Eq. (anonymization):
          For each (start_k, end_k, Type_k) in reverse order:
            text = text[:start_k] + placeholder[Type_k] + text[end_k:]
        """
        if not entities:
            return text

        # Step 2 (paper): Gather type + position
        # Step 3 (paper): Sort END→START — critical for index preservation
        sorted_ents = sorted(entities, key=lambda e: e["start"], reverse=True)

        result = text
        for e in sorted_ents:
            val = e["value"]

            # FP1/FP2: skip whitelisted common words
            if _is_whitelisted(val):
                e["masked"] = val
                continue

            replacement  = replacement_fn(e)
            e["masked"]  = replacement

            # Paper's exact replacement formula:
            # text = text[:start] + placeholder + text[end:]
            result = result[:e["start"]] + replacement + result[e["end"]:]

        return result

    # ── REPLACEMENT FUNCTIONS (one per mode) ─────────────────

    def _replacement_redact(self, entity: Dict) -> str:
        """
        Paper's primary anonymization mode (§"Anonymization").
        Uses REDACT_PLACEHOLDERS map (paper Fig.8–12).
        e.g. "John Smith" → "[NAME REDACTED]"
        """
        etype = entity["type"]
        return REDACT_PLACEHOLDERS.get(etype, f"[{etype} REDACTED]")

    def _replacement_mask(self, entity: Dict) -> str:
        """
        Visual partial masking.
        Security-hardened (v3 fixes C1–C9 applied).
        e.g. "9876543210" → "+91**********"
        """
        return _partial_mask(entity["value"].strip(), entity["type"])

    def _replacement_tokenize(self, entity: Dict) -> str:
        """
        Deterministic reversible token.
        Same value always gets same token — consistent across doc.
        e.g. "john@example.com" → "[EMAIL_a3f2b1]"
        """
        return self._tokenize(entity["value"], entity["type"])

    # ── TOKENIZER ────────────────────────────────────────────

    def _tokenize(self, value: str, etype: str) -> str:
        """
        Hash-based deterministic token.
        Same entity value always maps to the same token
        (within one masker session).
        """
        key = f"{etype}:{value}"
        if key not in self._token_map:
            h     = hashlib.sha256(key.encode()).hexdigest()[:6]
            token = f"[{etype}_{h}]"
            self._token_map[key]     = token
            self._reverse_map[token] = value
        return self._token_map[key]

    # ── CONVENIENCE WRAPPERS ─────────────────────────────────

    def redact(self, text: str, entities: List[Dict]) -> str:
        """Paper's default: replace PII with [TYPE REDACTED] labels."""
        result, _ = self.mask(text, entities, mode="redact")
        return result

    def mask_visual(self, text: str, entities: List[Dict]) -> str:
        """Visual masking: replace PII with partial block characters."""
        result, _ = self.mask(text, entities, mode="mask")
        return result

    def tokenize(self, text: str,
                 entities: List[Dict]) -> Tuple[str, Dict]:
        """Reversible tokenization. Returns (tokenized_text, token_map)."""
        result, token_map = self.mask(text, entities, mode="tokenize")
        return result, token_map

    def full_report(self, text: str, entities: List[Dict]) -> Dict:
        """
        Run all three modes and return a complete report dict.
        Useful for audit.py integration.

        Returns:
            {original, redacted, masked, tokenized,
             token_map, entities, summary, risk_score}
        """
        from copy import deepcopy
        ents_copy = deepcopy(entities)

        redacted,  _         = self.mask(text, deepcopy(entities), "redact")
        masked,    _         = self.mask(text, deepcopy(entities), "mask")
        tokenized, token_map = self.mask(text, deepcopy(entities), "tokenize")

        summary: Dict[str, int] = {}
        for e in ents_copy:
            summary[e["type"]] = summary.get(e["type"], 0) + 1

        pii_chars  = sum(e["end"] - e["start"] for e in ents_copy)
        risk_score = round(min(pii_chars / max(len(text), 1), 1.0), 4)

        return {
            "original":   text,
            "redacted":   redacted,
            "masked":     masked,
            "tokenized":  tokenized,
            "token_map":  token_map,
            "entities":   ents_copy,
            "summary":    summary,
            "risk_score": risk_score,
        }

    # ── SELECTIVE MASKING ─────────────────────────────────────

    def redact_by_category(self, text: str,
                           entities: List[Dict],
                           categories: List[str],
                           mode: str = "redact") -> str:
        """Mask only entities belonging to specified categories."""
        filtered = [e for e in entities
                    if e.get("cat", "") in categories]
        result, _ = self.mask(text, filtered, mode)
        return result

    def redact_financial_only(self, text: str,
                              entities: List[Dict]) -> str:
        return self.redact_by_category(text, entities, ["financial"])

    def redact_ids_only(self, text: str,
                        entities: List[Dict]) -> str:
        return self.redact_by_category(text, entities, ["ids"])

    def redact_contact_only(self, text: str,
                            entities: List[Dict]) -> str:
        return self.redact_by_category(text, entities, ["contact"])


# ─────────────────────────────────────────────────────────────
# PARTIAL MASK FUNCTIONS  (v3 security hardening, all fixes)
# Called only in mode="mask".
# mode="redact" uses REDACT_PLACEHOLDERS above (paper default).
# ─────────────────────────────────────────────────────────────

def _partial_mask(v: str, etype: str) -> str:
    """
    Security-hardened partial masking per entity type.
    All C1–C9 fixes from v3 applied.
    """

    # ── Identity Documents ────────────────────────────────────

    if etype == "AADHAAR":
        # Fully mask ALL 12 digits (UIDAI compliance — no digits exposed)
        # e.g. 2345 6789 0123 → XXXX XXXX XXXX
        return "XXXX XXXX XXXX"

    if etype == "PAN":
        # Fully mask PAN — showing first 2 chars still reveals entity type/region
        return "*" * len(v) if len(v) <= 10 else "[PAN REDACTED]"

    if etype == "PASSPORT":
        # Fully mask all passport characters
        return "*" * len(v) if len(v) <= 8 else "[PASSPORT REDACTED]"

    if etype == "VOTER_ID":
        # Keep state prefix (first 2 letters) only
        if len(v) >= 3:
            return v[:2] + "*" * (len(v) - 2)
        return "*" * len(v)

    if etype == "DL":
        # FIX C6: Full number was visible before
        # New: Keep state code (2 letters), mask all digits
        m = re.match(r'^([A-Z]{2})', v)
        prefix = m.group(1) if m else ''
        return prefix + "-" + "*" * max(8, len(v) - len(prefix) - 1)

    if etype == "GST":
        # Keep state code (2 digits) only
        digits = re.sub(r'\D', '', v)
        if len(digits) >= 2:
            return digits[:2] + "*" * (len(v) - 2)
        return "*" * len(v)

    # ── Contact ───────────────────────────────────────────────

    if etype == "EMAIL":
        # FIX C4: Was j****@e***.exam (domain fragments visible)
        # New: Keep first 2 chars of local only, hide entire domain
        if "@" in v:
            local, _ = v.split("@", 1)
            masked_local = local[:2] + "*" * max(3, len(local) - 2)
            return f"{masked_local}@***.*"
        return v[:2] + "***"

    if etype == "PHONE":
        # Show first 3 digits of the 10-digit number, mask remaining 7
        # e.g. +91 9876543210 → +91 987*******
        digits = re.sub(r'\D', '', v)
        if digits.startswith('91') and len(digits) == 12:
            core = digits[2:]          # strip country code → 10 digits
            return f"+91 {core[:3]}*******"
        if digits.startswith('0') and len(digits) == 11:
            core = digits[1:]
            return f"0{core[:3]}*******"
        if len(digits) == 10:
            return f"+91 {digits[:3]}*******"
        # Fallback: show first 3 of whatever digits are present
        return digits[:3] + "*" * max(0, len(digits) - 3)

    if etype == "UPI":
        if "@" in v:
            handle, _ = v.split("@", 1)
            return handle[:2] + "***@***"
        return v[:2] + "***"

    # ── Financial ─────────────────────────────────────────────

    if etype in ("CARD", "CREDIT_CARD"):
        # C7: Show last 4 only (standard banking practice)
        # Change to "**** **** **** ****" for max security environments
        digits = re.sub(r'\D', '', v)
        if len(digits) == 16:
            return f"**** **** **** {digits[-4:]}"
        if len(digits) == 15:          # Amex
            return f"**** ****** *{digits[-4:]}"
        return "**** **** **** ****"

    if etype == "CVV":
        return re.sub(r'\d', '*', v)

    if etype == "IFSC":
        # Keep bank code (first 4 letters), mask branch digits
        if len(v) >= 4:
            return v[:4] + "*" * (len(v) - 4)
        return "*" * len(v)

    if etype == "SWIFT":
        if len(v) >= 4:
            return v[:4] + "*" * (len(v) - 4)
        return "****"

    if etype == "ACCOUNT":
        # Never expose last 4 digits of bank account
        clean = re.sub(r'\D', '', v)
        return "X" * max(len(clean), 12)

    # ── Network ───────────────────────────────────────────────

    if etype == "IP":
        # FIX C5: Was 192.168.*.* (first 2 octets exposed)
        # New: mask ALL octets
        return "***.***.*.*"

    # ── Dates ─────────────────────────────────────────────────

    if etype == "DOB":
        # Mask day only, keep month+year for context
        masked = re.sub(r'^(\d{1,2})', 'XX', v, count=1)
        masked = re.sub(r'(\d{4}-\d{2}-)(\d{2})$',
                        lambda m: m.group(1) + 'XX', masked)
        return masked

    # ── Person / Address ──────────────────────────────────────

    if etype in ("PERSON", "NAME"):
        # Names MUST be fully masked — PII compliance requires this
        parts = v.strip().split()
        if len(parts) >= 2:
            return " ".join(p[0] + "*" * (len(p) - 1) if len(p) > 1 else "*" for p in parts)
        return v[0] + "*" * (len(v) - 1) if len(v) > 1 else "*"

    if etype == "ADDRESS":
        # Only mask if the address contains a plot/house/flat/door number
        # City-only or landmark-only addresses are NOT masked
        has_number = bool(re.search(
            r'(?:plot|flat|house|door|h\.no|hno|f\.no|no\.?|#|'
            r'block|sector|apt|apartment|room|floor|bldg|building)'
            r'[\s.#\-]*\d+',
            v, re.IGNORECASE
        ))
        has_street_number = bool(re.search(r'\b\d+[\s,]+\w', v))
        if has_number or has_street_number:
            return "[ADDRESS MASKED]"
        # City / state / landmark only — keep as-is
        return v

    # ── Credentials ───────────────────────────────────────────

    if etype == "PASSWORD":
        # FIX C9: Completely masked — never show prefix or suffix
        return "[PASSWORD MASKED]"

    if etype == "USERNAME":
        if len(v) > 4:
            return v[:2] + "*" * (len(v) - 2)
        return "*" * len(v)

    # ── Other ─────────────────────────────────────────────────

    if etype == "PINCODE":
        digits = re.sub(r'\D', '', v)
        return digits[:2] + "****" if len(digits) >= 6 else "******"

    if etype == "URL":
        # Show protocol only
        m = re.match(r'(https?://)', v)
        return (m.group(1) if m else "") + "***"

    if etype == "SSN":
        # Standard US practice: ***-**-XXXX (show last 4)
        digits = re.sub(r'\D', '', v)
        if len(digits) == 9:
            return f"***-**-{digits[-4:]}"
        return "***-**-****"

    # Generic fallback
    if len(v) > 4:
        return v[:2] + "*" * (len(v) - 3) + v[-1]
    return "*" * len(v)


# ─────────────────────────────────────────────────────────────
# STATELESS CONVENIENCE FUNCTIONS
# ─────────────────────────────────────────────────────────────

def redact(text: str, entities: List[Dict]) -> str:
    """
    Paper's default anonymization — [TYPE REDACTED] placeholders.
    Uses end→start replacement per paper §"Anonymization".
    """
    return PIIMasker().redact(text, entities)


def mask(text: str, entities: List[Dict]) -> str:
    """Visual masking — security-hardened partial blocks."""
    return PIIMasker().mask_visual(text, entities)


def tokenize(text: str,
             entities: List[Dict]) -> Tuple[str, Dict]:
    """
    Reversible tokenization.
    Returns (tokenized_text, token_map).
    token_map: { "[TYPE_hash]" → "original_value" }
    Pass token_map to restore() to reverse.
    """
    m = PIIMasker()
    result, _ = m.tokenize(text, entities)
    # Return the reverse map (token → original) for restore()
    return result, m.get_token_map()


def restore(tokenized_text: str, token_map: Dict[str, str]) -> str:
    """
    Stateless restore — reverses tokenize().
    token_map is the second return value of tokenize().
    Maps [TYPE_hash] tokens back to original PII values.
    """
    result = tokenized_text
    # Sort longest tokens first to avoid partial replacements
    for token in sorted(token_map, key=len, reverse=True):
        result = result.replace(token, token_map[token])
    return result


def full_report(text: str, entities: List[Dict]) -> Dict:
    """
    Complete anonymization report.
    {original, redacted, masked, tokenized, token_map,
     entities, summary, risk_score}
    """
    m = PIIMasker()
    return m.full_report(text, entities)

def batch_redact(texts: List[str],
                 detector,
                 mode: str = "redact") -> List[Dict]:
    """
    Batch process texts through detect → anonymize pipeline.
    Returns list of {original, anonymized, entities, summary, risk_score}.
    """
    masker  = PIIMasker()
    results = []
    for text in texts:
        entities  = detector.detect_all(text)
        anonymized, _ = masker.mask(text, entities, mode=mode)
        summary: Dict[str, int] = {}
        for e in entities:
            summary[e["type"]] = summary.get(e["type"], 0) + 1
        pii_chars  = sum(e["end"] - e["start"] for e in entities)
        risk_score = round(min(pii_chars / max(len(text), 1), 1.0), 4)
        results.append({
            "original":   text,
            "anonymized": anonymized,
            "entities":   entities,
            "summary":    summary,
            "risk_score": risk_score,
        })
    return results
