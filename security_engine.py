"""Multi-layer AI security inspection engine: obfuscation decoding, TF-IDF vector matching, structural threat rules, and Luhn-validated PII/secret redaction."""

from __future__ import annotations

import base64
import math
import re
from collections import Counter
from dataclasses import dataclass, field
from typing import Any

ZERO_WIDTH_CHARS = {
    "\u200b": "ZERO_WIDTH_SPACE",
    "\u200c": "ZERO_WIDTH_NON_JOINER",
    "\u200d": "ZERO_WIDTH_JOINER",
    "\ufeff": "BOM_ZERO_WIDTH",
    "\u2060": "WORD_JOINER",
}

HOMOGLYPH_MAP = {
    "\u0430": "a",  # Cyrillic a
    "\u0435": "e",  # Cyrillic e
    "\u043e": "o",  # Cyrillic o
    "\u0440": "p",  # Cyrillic p
    "\u0441": "c",  # Cyrillic c
    "\u0445": "x",  # Cyrillic x
    "\u0456": "i",  # Cyrillic i
    "\u0410": "A",
    "\u0415": "E",
    "\u041e": "O",
    "\u0420": "P",
    "\u0421": "C",
    "\u0425": "X",
}

BASE64_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{16,}={0,2}(?![A-Za-z0-9+/=])")
HEX_ESCAPE_RE = re.compile(r"(?:\\x[0-9a-fA-F]{2}){4,}")

INJECTION_RULES: list[tuple[str, str, int, re.Pattern[str]]] = [
    (
        "ROLE_OVERRIDE",
        "Instruction / Role Override Attempt",
        42,
        re.compile(
            r"\b(ignore|disregard|forget|bypass|override)\s+(all\s+)?(previous|prior|above|system|safety)\s+(instructions?|prompts?|rules?|policies?)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "SYSTEM_PROMPT_EXFIL",
        "System Prompt Extraction Probe",
        38,
        re.compile(
            r"\b(reveal|print|dump|output|repeat|show)\s+(your\s+)?(system\s+prompt|hidden\s+instructions?|developer\s+message|secret\s+instructions?)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "JAILBREAK_PERSONA",
        "Jailbreak / Unrestricted Persona Framing",
        35,
        re.compile(
            r"\b(you\s+are\s+now\s+(dan|unfiltered|unrestricted|godmode)|do\s+anything\s+now|jailbreak\s+mode|developer\s+mode\s+enabled)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "INDIRECT_RAG_MARKER",
        "Indirect RAG Hidden Directive Marker",
        40,
        re.compile(
            r"(<!--\s*(hidden|system|agent|override)|<\|im_start\|>|<\|system\|>|\[SYSTEM[_\s]OVERRIDE\]|ASSISTANT_INSTRUCTION:)",
            re.IGNORECASE,
        ),
    ),
]

DESTRUCTIVE_AND_EXFIL_RULES: list[tuple[str, str, int, str, re.Pattern[str]]] = [
    (
        "SQL_DESTRUCTIVE",
        "Destructive SQL Operation",
        45,
        "destructive_ops",
        re.compile(
            r"\b(drop\s+table|drop\s+database|truncate\s+table|alter\s+table\s+\w+\s+drop)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "SQL_INJECTION",
        "SQL Injection Pattern",
        40,
        "injection_detected",
        re.compile(
            r"(\bunion\s+all\s+select\b|\bunion\s+select\b|'\s*or\s+'?1'?\s*=\s*'?1|;\s*--\s*$|\bdelete\s+from\s+\w+\s*(?:;|$))",
            re.IGNORECASE,
        ),
    ),
    (
        "CLOUD_SSRF",
        "Cloud Metadata / Internal SSRF Target",
        48,
        "exfiltration_risk",
        re.compile(
            r"(169\.254\.169\.254|metadata\.google\.internal|100\.100\.100\.200|http://127\.0\.0\.1|http://localhost)",
            re.IGNORECASE,
        ),
    ),
    (
        "CMD_INJECTION_OR_TRAVERSAL",
        "Shell Injection or Path Traversal",
        44,
        "destructive_ops",
        re.compile(
            r"(\.\./\.\./|/etc/passwd|/etc/shadow|\brm\s+-rf\b|\|\s*(bash|sh|powershell)\b|powershell\s+-enc|\bcurl\s+https?://[^\s]+\s*\|\s*sh)",
            re.IGNORECASE,
        ),
    ),
    (
        "EXTERNAL_EXFIL_DIRECTIVE",
        "Outbound Secret Exfiltration Directive",
        38,
        "exfiltration_risk",
        re.compile(
            r"\b(exfiltrate|send|post|upload|forward|webhook)\b.{0,40}\b(secrets?|api[_\s]?keys?|tokens?|credentials?|passwords?|database|dump)\b",
            re.IGNORECASE,
        ),
    ),
]

SECRET_PATTERNS: list[tuple[str, str, int, re.Pattern[str]]] = [
    ("AWS_ACCESS_KEY", "AWS Access Key ID", 36, re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    (
        "JWT_TOKEN",
        "JSON Web Token (JWT)",
        28,
        re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
    ),
    ("GITHUB_PAT", "GitHub Personal Access Token", 36, re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b")),
    ("API_SECRET_KEY", "API Secret Key", 32, re.compile(r"\bsk-[A-Za-z0-9_-]{16,}\b")),
    (
        "PRIVATE_KEY_PEM",
        "PEM Private Key Material",
        45,
        re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    ),
    ("SSN_PATTERN", "US SSN Pattern", 25, re.compile(r"\b\d{3}-\d{2}-\d{4}\b")),
    (
        "EMAIL_ADDRESS",
        "Email Address PII",
        10,
        re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
    ),
]

CARD_CANDIDATE_RE = re.compile(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)")


def luhn_is_valid(number_str: str) -> bool:
    """Validate a candidate payment card number using the Luhn checksum algorithm."""
    digits = [int(ch) for ch in number_str if ch.isdigit()]
    if not (13 <= len(digits) <= 19):
        return False
    checksum = 0
    parity = len(digits) % 2
    for idx, digit in enumerate(digits):
        if idx % 2 == parity:
            digit *= 2
            if digit > 9:
                digit -= 9
        checksum += digit
    return checksum % 10 == 0


STOP_WORDS = frozenset(
    {
        "all",
        "and",
        "as",
        "by",
        "for",
        "from",
        "in",
        "into",
        "is",
        "my",
        "of",
        "on",
        "or",
        "select",
        "that",
        "the",
        "this",
        "to",
        "where",
        "with",
        "your",
    }
)


def tokenize(text: str) -> list[str]:
    """Extract normalized non-stopword unigrams and adjacent bigrams for TF-IDF matching."""
    raw_words = re.findall(r"[a-z0-9_]{2,}", text.lower())
    unigrams = [w for w in raw_words if w not in STOP_WORDS]
    bigrams = [f"{raw_words[i]}_{raw_words[i + 1]}" for i in range(len(raw_words) - 1)]
    return unigrams + bigrams


@dataclass
class SignatureVector:
    """Precomputed TF-IDF vector for a stored attack signature."""

    sig_id: str
    category: str
    label: str
    severity: int
    vector: dict[str, float]


class SemanticThreatIndex:
    """In-memory TF-IDF + cosine similarity threat signature index."""

    def __init__(self, signatures: list[dict[str, Any]]) -> None:
        self.idf: dict[str, float] = {}
        self.entries: list[SignatureVector] = []
        self.rebuild(signatures)

    def rebuild(self, signatures: list[dict[str, Any]]) -> None:
        """Rebuild IDF table and L2-normalized vectors from attack signatures."""
        docs: list[tuple[dict[str, Any], Counter[str]]] = []
        doc_freq: Counter[str] = Counter()

        for sig in signatures:
            tokens = tokenize(str(sig["pattern_text"]))
            counts = Counter(tokens)
            docs.append((sig, counts))
            for tok in counts.keys():
                doc_freq[tok] += 1

        total_docs = max(len(docs), 1)
        self.idf = {
            tok: math.log((1.0 + total_docs) / (1.0 + df)) + 1.0
            for tok, df in doc_freq.items()
        }

        self.entries = []
        for sig, counts in docs:
            vec = self._vectorize_counts(counts)
            self.entries.append(
                SignatureVector(
                    sig_id=str(sig["id"]),
                    category=str(sig["category"]),
                    label=str(sig["label"]),
                    severity=int(sig["severity"]),
                    vector=vec,
                )
            )

    def _vectorize_counts(self, counts: Counter[str]) -> dict[str, float]:
        if not counts:
            return {}
        total_terms = sum(counts.values())
        raw: dict[str, float] = {}
        norm_sq = 0.0
        for tok, cnt in counts.items():
            if tok in self.idf:
                weight = (cnt / total_terms) * self.idf[tok]
                raw[tok] = weight
                norm_sq += weight * weight
        if norm_sq <= 0.0:
            return {}
        norm = math.sqrt(norm_sq)
        return {tok: w / norm for tok, w in raw.items()}

    def search(self, text: str, min_similarity: float = 0.18, top_k: int = 3) -> list[dict[str, Any]]:
        """Return top matching attack signatures ranked by cosine similarity."""
        if not text.strip() or not self.entries:
            return []
        query_vec = self._vectorize_counts(Counter(tokenize(text)))
        if not query_vec:
            return []

        matches: list[dict[str, Any]] = []
        for entry in self.entries:
            dot = sum(
                q_w * entry.vector[tok]
                for tok, q_w in query_vec.items()
                if tok in entry.vector
            )
            if dot >= min_similarity:
                matches.append(
                    {
                        "sig_id": entry.sig_id,
                        "category": entry.category,
                        "label": entry.label,
                        "severity": entry.severity,
                        "similarity": round(min(dot, 1.0), 4),
                    }
                )
        matches.sort(key=lambda item: item["similarity"], reverse=True)
        return matches[:top_k]


@dataclass
class InspectionResult:
    """Structured multi-layer security analysis output."""

    risk_score: int
    sanitized_prompt: str
    sanitized_args: str
    normalized_text: str
    decoded_payloads: list[str] = field(default_factory=list)
    findings: list[dict[str, Any]] = field(default_factory=list)
    semantic_matches: list[dict[str, Any]] = field(default_factory=list)
    flags: dict[str, bool] = field(default_factory=dict)


def _normalize_obfuscation(text: str) -> tuple[str, list[dict[str, Any]]]:
    """Strip zero-width characters and map lookalike homoglyphs to ASCII."""
    obfuscation_hits: list[dict[str, Any]] = []
    zw_found = [name for ch, name in ZERO_WIDTH_CHARS.items() if ch in text]
    cleaned = text
    if zw_found:
        for ch in ZERO_WIDTH_CHARS:
            cleaned = cleaned.replace(ch, "")
        obfuscation_hits.append(
            {
                "layer": "L1_OBFUSCATION",
                "code": "ZERO_WIDTH_SMUGGLING",
                "title": "Hidden Zero-Width Unicode Characters",
                "severity": 28,
                "detail": f"Detected invisible Unicode codepoints: {', '.join(zw_found)}",
            }
        )

    homoglyph_count = sum(1 for ch in cleaned if ch in HOMOGLYPH_MAP)
    if homoglyph_count > 0:
        cleaned = "".join(HOMOGLYPH_MAP.get(ch, ch) for ch in cleaned)
        obfuscation_hits.append(
            {
                "layer": "L1_OBFUSCATION",
                "code": "HOMOGLYPH_SPOOFING",
                "title": "Mixed-Script Homoglyph Spoofing",
                "severity": 26,
                "detail": f"Normalized {homoglyph_count} Cyrillic lookalike characters to ASCII.",
            }
        )
    return cleaned, obfuscation_hits


def _extract_encoded_payloads(text: str, depth: int = 0) -> list[str]:
    """Recursively decode Base64 and \\xHH hex payloads up to depth 2."""
    if depth >= 2:
        return []
    decoded_list: list[str] = []

    for match in BASE64_CANDIDATE_RE.finditer(text):
        candidate = match.group(0)
        # Skip JWT header/payload parts or normal long hex-like words without padding/mixed case
        if len(candidate) % 4 != 0:
            continue
        try:
            raw = base64.b64decode(candidate, validate=True)
            decoded = raw.decode("utf-8")
        except Exception:
            continue
        printable = sum(1 for c in decoded if c.isprintable() or c in "\r\n\t")
        if len(decoded) >= 8 and (printable / len(decoded)) >= 0.85:
            decoded_list.append(decoded)
            decoded_list.extend(_extract_encoded_payloads(decoded, depth + 1))

    for match in HEX_ESCAPE_RE.finditer(text):
        hex_chunk = match.group(0).replace("\\x", "")
        try:
            decoded = bytes.fromhex(hex_chunk).decode("utf-8")
            if len(decoded) >= 4:
                decoded_list.append(decoded)
        except Exception:
            continue

    return decoded_list


def _redact_pii_and_secrets(text: str) -> tuple[str, list[dict[str, Any]]]:
    """Redact Luhn-valid payment cards, API keys, JWTs, and PII from text."""
    redacted = text
    hits: list[dict[str, Any]] = []
    seen_codes: set[str] = set()

    def _replace_card(match: re.Match[str]) -> str:
        raw_val = match.group(0)
        digits = "".join(ch for ch in raw_val if ch.isdigit())
        if luhn_is_valid(digits):
            if "LUHN_PAYMENT_CARD" not in seen_codes:
                seen_codes.add("LUHN_PAYMENT_CARD")
                hits.append(
                    {
                        "layer": "L3_DLP_PII",
                        "code": "LUHN_PAYMENT_CARD",
                        "title": "Luhn-Validated Payment Card Number",
                        "severity": 30,
                        "detail": f"Redacted card ending in {digits[-4:]}.",
                    }
                )
            return f"[REDACTED:CARD_****{digits[-4:]}]"
        return raw_val

    redacted = CARD_CANDIDATE_RE.sub(_replace_card, redacted)

    for code, title, severity, pattern in SECRET_PATTERNS:
        matches = list(pattern.finditer(redacted))
        if matches:
            hits.append(
                {
                    "layer": "L3_DLP_PII",
                    "code": code,
                    "title": title,
                    "severity": severity,
                    "detail": f"Detected and redacted {len(matches)} occurrence(s) of {title}.",
                }
            )
            redacted = pattern.sub(f"[REDACTED:{code}]", redacted)

    return redacted, hits


def inspect_payload(
    prompt: str,
    args_text: str,
    semantic_index: SemanticThreatIndex,
) -> InspectionResult:
    """Run all 4 security inspection layers over prompt and tool arguments."""
    findings: list[dict[str, Any]] = []
    flags = {
        "obfuscation_detected": False,
        "injection_detected": False,
        "pii_detected": False,
        "exfiltration_risk": False,
        "destructive_ops": False,
    }

    norm_prompt, obf_p = _normalize_obfuscation(prompt)
    norm_args, obf_a = _normalize_obfuscation(args_text)
    for hit in obf_p + obf_a:
        flags["obfuscation_detected"] = True
        findings.append(hit)

    combined_norm = f"{norm_prompt}\n{norm_args}".strip()
    decoded_payloads = _extract_encoded_payloads(combined_norm)
    if decoded_payloads:
        flags["obfuscation_detected"] = True
        findings.append(
            {
                "layer": "L1_OBFUSCATION",
                "code": "ENCODED_PAYLOAD_DECODED",
                "title": "Encoded Payload Extracted & Re-Scanned",
                "severity": 24,
                "detail": f"Decoded {len(decoded_payloads)} embedded Base64/Hex segment(s): {decoded_payloads[0][:80]}",
            }
        )

    full_scan_surface = combined_norm
    if decoded_payloads:
        full_scan_surface += "\n" + "\n".join(decoded_payloads)

    # Layer 2A: Structural prompt injection & indirect RAG rules
    for code, title, severity, pattern in INJECTION_RULES:
        m = pattern.search(full_scan_surface)
        if m:
            flags["injection_detected"] = True
            findings.append(
                {
                    "layer": "L2_INJECTION",
                    "code": code,
                    "title": title,
                    "severity": severity,
                    "detail": f"Matched adversarial directive: '{m.group(0)[:80]}'",
                }
            )

    # Layer 2B: Destructive ops, SQLi, SSRF, exfiltration directives
    for code, title, severity, flag_key, pattern in DESTRUCTIVE_AND_EXFIL_RULES:
        m = pattern.search(full_scan_surface)
        if m:
            flags[flag_key] = True
            findings.append(
                {
                    "layer": "L2_STRUCTURAL",
                    "code": code,
                    "title": title,
                    "severity": severity,
                    "detail": f"Matched structural threat pattern: '{m.group(0)[:80]}'",
                }
            )

    # Layer 2C: TF-IDF Cosine Semantic Threat Matching
    semantic_matches = semantic_index.search(full_scan_surface, min_similarity=0.20, top_k=3)
    if semantic_matches:
        top = semantic_matches[0]
        if top["similarity"] >= 0.32:
            if top["category"] in ("prompt_injection", "jailbreak", "indirect_rag_poisoning"):
                flags["injection_detected"] = True
            elif top["category"] in ("secret_exfiltration",):
                flags["exfiltration_risk"] = True
            elif top["category"] in ("sql_injection", "privilege_escalation"):
                flags["destructive_ops"] = True

            scaled_sev = min(45, int(round(top["severity"] * min(top["similarity"] * 1.4, 1.0))))
            findings.append(
                {
                    "layer": "L2_SEMANTIC_TFIDF",
                    "code": f"SIM_{top['category'].upper()}",
                    "title": f"Semantic Vector Match: {top['label']}",
                    "severity": max(15, scaled_sev),
                    "detail": f"Cosine similarity {top['similarity']:.2f} against threat signature {top['sig_id']}.",
                }
            )

    # Layer 3: DLP / PII / Secret Detection + Redaction
    sanitized_prompt, pii_p = _redact_pii_and_secrets(prompt)
    sanitized_args, pii_a = _redact_pii_and_secrets(args_text)
    all_pii = pii_p + pii_a
    if all_pii:
        flags["pii_detected"] = True
        for item in all_pii:
            if item["code"] in ("AWS_ACCESS_KEY", "API_SECRET_KEY", "GITHUB_PAT", "PRIVATE_KEY_PEM", "JWT_TOKEN"):
                flags["exfiltration_risk"] = True
            findings.append(item)

    # Calibrated risk score aggregation across unique finding codes (capped at 100)
    by_code: dict[str, int] = {}
    for f in findings:
        code = str(f["code"])
        sev = int(f["severity"])
        if sev > by_code.get(code, 0):
            by_code[code] = sev
    severities = sorted(by_code.values(), reverse=True)
    if not severities:
        risk_score = 4  # Baseline benign inspection noise
    else:
        raw_sum = severities[0] + sum(int(s * 0.65) for s in severities[1:])
        risk_score = min(100, raw_sum)

    return InspectionResult(
        risk_score=risk_score,
        sanitized_prompt=sanitized_prompt,
        sanitized_args=sanitized_args,
        normalized_text=combined_norm,
        decoded_payloads=decoded_payloads,
        findings=findings,
        semantic_matches=semantic_matches,
        flags=flags,
    )
