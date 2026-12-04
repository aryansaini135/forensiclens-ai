"""Text, log, and evidence-statement forensic heuristic analyzer.

Performs explainable, deterministic linguistic & structural checks without paid APIs:
1. SHA-256 cryptographic hash verification.
2. Hidden/zero-width Unicode character & mixed-script homoglyph detection.
3. Anti-forensic / log-tampering & fabrication indicator scoring.
4. Social-engineering / coercion / phishing / financial fraud signal detection.
5. Timestamp sequence & malformed date/time anomaly checks.
6. Obfuscated Base64/hex payloads & Shannon entropy profiling.
"""

from collections import Counter
from datetime import datetime, timezone
import math
import re
from typing import Dict, List, Optional, Tuple

from app.schemas import AnalysisResponse, ForensicFinding, RiskLevel
from app.services.hashing import compute_sha256_text, verify_sha256

ZERO_WIDTH_CHARS = {
    "\u200b": "ZERO WIDTH SPACE",
    "\u200c": "ZERO WIDTH NON-JOINER",
    "\u200d": "ZERO WIDTH JOINER",
    "\ufeff": "BYTE ORDER MARK",
    "\u2060": "WORD JOINER",
}

# Explicit anti-forensic commands or tampering/alteration cues
TAMPER_PATTERNS: List[Tuple[str, str, int]] = [
    (r"\b(wevtutil\s+cl|clear-eventlog|rm\s+-rf\s+/var/log|unset\s+histfile|shred\s+-u)\b", "Anti-Forensic Log Wiping Command", 30),
    (r"\b(backdated|back-dated|forged|doctored|fabricated|falsified|altered\s+timestamp|spoofed)\b", "Explicit Alteration / Forgery Indicator", 25),
    (r"\b(deleted\s+logs?|wiped\s+history|scrubbed\s+metadata|redacted\s+after)\b", "Evidence Deletion / Scrubbing Reference", 22),
]

# Social-engineering / urgency / fraud indicators
FRAUD_PATTERNS: List[Tuple[str, str]] = [
    (r"\b(urgent|immediately|within\s+24\s+hours|act\s+now|final\s+warning)\b", "High-Urgency Pressure Language"),
    (r"\b(wire\s+transfer|gift\s+card|crypto\s+wallet|bitcoin\s+address|bank\s+routing)\b", "High-Risk Financial Transfer Cue"),
    (r"\b(verify\s+your\s+password|share\s+otp|account\s+suspended|click\s+the\s+link\s+below)\b", "Credential Harvesting / Phishing Cue"),
    (r"\b(do\s+not\s+tell|keep\s+this\s+confidential|bypass\s+approval)\b", "Secrecy / Policy Bypass Cue"),
]

# Unedited AI-template / placeholder leakage indicators
TEMPLATE_PATTERNS = (
    r"as an ai language model",
    r"\[insert\s+[a-z0-9_\s]+\]",
    r"lorem ipsum",
    r"<\s*placeholder\s*>",
)

ISO_TIMESTAMP_RE = re.compile(r"\b(\d{4}-\d{2}-\d{2})(?:[T\s](\d{2}:\d{2}(?::\d{2})?))?\b")
BASE64_BLOB_RE = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{40,}={0,2}(?![A-Za-z0-9+/])")
IP_URL_RE = re.compile(r"https?://\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?(?:/\S*)?", re.IGNORECASE)


def _shannon_entropy(text: str) -> float:
    """Calculate character-level Shannon entropy in bits per symbol."""
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return round(-sum((c / length) * math.log2(c / length) for c in counts.values()), 3)


def _has_mixed_latin_cyrillic(text: str) -> List[str]:
    """Detect tokens mixing Latin and Cyrillic letters (homoglyph spoofing)."""
    suspicious_tokens: List[str] = []
    for token in re.findall(r"\b\w+\b", text):
        has_latin = any("a" <= ch.lower() <= "z" for ch in token)
        has_cyrillic = any("\u0400" <= ch <= "\u04ff" for ch in token)
        if has_latin and has_cyrillic:
            suspicious_tokens.append(token)
    return suspicious_tokens


def _inspect_timestamps(text: str) -> Tuple[List[str], List[str]]:
    """Extract ISO dates/timestamps and flag invalid or out-of-order log sequences."""
    matches = ISO_TIMESTAMP_RE.findall(text)
    parsed_timestamps: List[datetime] = []
    raw_timestamps: List[str] = []
    anomalies: List[str] = []
    current_year = datetime.now(timezone.utc).year

    for date_part, time_part in matches:
        raw = f"{date_part} {time_part}".strip()
        raw_timestamps.append(raw)
        try:
            if time_part:
                fmt = "%Y-%m-%d %H:%M:%S" if len(time_part) == 8 else "%Y-%m-%d %H:%M"
                dt = datetime.strptime(f"{date_part} {time_part}", fmt)
            else:
                dt = datetime.strptime(date_part, "%Y-%m-%d")
            parsed_timestamps.append(dt)
            if dt.year > current_year + 1:
                anomalies.append(f"Implausible future date: {raw}")
        except ValueError:
            anomalies.append(f"Malformed calendar date/time: {raw}")

    # Check if log sequence appears out of chronological order
    if len(parsed_timestamps) >= 2:
        regressions = sum(
            1 for idx in range(1, len(parsed_timestamps))
            if parsed_timestamps[idx] < parsed_timestamps[idx - 1]
        )
        if regressions > 0:
            anomalies.append(
                f"Detected {regressions} chronological regression(s) across {len(parsed_timestamps)} timestamps."
            )

    return raw_timestamps[:20], anomalies


def _risk_level_from_score(score: int) -> RiskLevel:
    if score >= 75:
        return "Critical"
    if score >= 50:
        return "High"
    if score >= 25:
        return "Medium"
    return "Low"


def analyze_text_evidence(
    text: str,
    source_type: str = "statement",
    expected_sha256: Optional[str] = None,
    notes: Optional[str] = None,
) -> AnalysisResponse:
    """Analyze text/log/statement evidence and return risk score & explainable findings."""
    findings: List[ForensicFinding] = []
    risk_score = 0

    # 1. SHA-256 verification
    computed_hash = compute_sha256_text(text)
    hash_result = verify_sha256(computed_hash, expected_sha256)
    if hash_result.status == "mismatch":
        impact = 45
        risk_score += impact
        findings.append(
            ForensicFinding(
                category="Hash Integrity",
                severity="critical",
                title="SHA-256 Hash Mismatch",
                description=(
                    "Submitted text does not match the expected SHA-256 hash. "
                    "At least one character or whitespace byte differs from the reference evidence."
                ),
                score_impact=impact,
                evidence_snippet=f"Computed: {computed_hash[:16]}... != Expected: {(hash_result.expected_sha256 or '')[:16]}...",
            )
        )
    elif hash_result.status == "matched":
        findings.append(
            ForensicFinding(
                category="Hash Integrity",
                severity="info",
                title="SHA-256 Integrity Verified",
                description="Submitted text matches the expected SHA-256 digest.",
                score_impact=0,
                evidence_snippet=computed_hash,
            )
        )

    # 2. Invisible / zero-width Unicode & homoglyph spoofing
    zw_found = [f"{name} (x{text.count(ch)})" for ch, name in ZERO_WIDTH_CHARS.items() if ch in text]
    if zw_found:
        impact = 24
        risk_score += impact
        findings.append(
            ForensicFinding(
                category="Unicode Obfuscation",
                severity="high",
                title="Invisible Zero-Width Characters Detected",
                description=(
                    "Zero-width Unicode characters can hide covert watermarks, break keyword "
                    "searches, or disguise spoofed identifiers."
                ),
                score_impact=impact,
                evidence_snippet=", ".join(zw_found),
            )
        )

    homoglyphs = _has_mixed_latin_cyrillic(text)
    if homoglyphs:
        impact = 26
        risk_score += impact
        findings.append(
            ForensicFinding(
                category="Unicode Obfuscation",
                severity="high",
                title="Mixed-Script Homoglyph Spoofing",
                description=(
                    "Words combine Latin and Cyrillic characters, a common technique for "
                    "lookalike domain or document spoofing."
                ),
                score_impact=impact,
                evidence_snippet=", ".join(homoglyphs[:5]),
            )
        )

    # 3. Anti-forensic & explicit tampering cues
    for pattern, title, impact in TAMPER_PATTERNS:
        match = re.search(pattern, text, re.IGNORECASE)
        if match:
            risk_score += impact
            findings.append(
                ForensicFinding(
                    category="Tamper Indicators",
                    severity="high" if impact < 28 else "critical",
                    title=title,
                    description="Text contains terminology or commands associated with evidence tampering or log wiping.",
                    score_impact=impact,
                    evidence_snippet=match.group(0),
                )
            )

    # 4. Social engineering / coercion / phishing signals
    fraud_hits: List[str] = []
    for pattern, label in FRAUD_PATTERNS:
        m = re.search(pattern, text, re.IGNORECASE)
        if m:
            fraud_hits.append(f"{label}: '{m.group(0)}'")
    if fraud_hits:
        impact = min(30, 10 * len(fraud_hits))
        risk_score += impact
        findings.append(
            ForensicFinding(
                category="Social Engineering",
                severity="high" if len(fraud_hits) >= 2 else "medium",
                title="Coercion / Fraud Linguistic Markers",
                description="Text contains urgency, secrecy, financial transfer, or credential-phishing patterns.",
                score_impact=impact,
                evidence_snippet="; ".join(fraud_hits[:4]),
            )
        )

    # 5. Timestamp & chronological anomalies
    raw_timestamps, ts_anomalies = _inspect_timestamps(text)
    if ts_anomalies:
        impact = min(24, 12 * len(ts_anomalies))
        risk_score += impact
        findings.append(
            ForensicFinding(
                category="Timestamp Analysis",
                severity="high",
                title="Chronological or Date Format Anomaly",
                description="Timestamps inside the text are malformed, implausibly futuristic, or out of order.",
                score_impact=impact,
                evidence_snippet=" | ".join(ts_anomalies[:3]),
            )
        )

    # 6. Obfuscated payloads & raw IP URLs
    base64_blobs = BASE64_BLOB_RE.findall(text)
    ip_urls = IP_URL_RE.findall(text)
    if base64_blobs or ip_urls:
        impact = 16
        risk_score += impact
        evidence_parts = []
        if base64_blobs:
            evidence_parts.append(f"{len(base64_blobs)} long Base64-like token(s)")
        if ip_urls:
            evidence_parts.append(f"Raw IP URL: {ip_urls[0]}")
        findings.append(
            ForensicFinding(
                category="Payload & Link Inspection",
                severity="medium",
                title="Encoded Payload or Raw IP URL Detected",
                description=(
                    "Presence of encoded Base64 strings or direct IP-address URLs warrants payload decoding."
                ),
                score_impact=impact,
                evidence_snippet="; ".join(evidence_parts),
            )
        )

    # 7. Unedited AI / template placeholder leakage
    template_hits = [p for p in TEMPLATE_PATTERNS if re.search(p, text, re.IGNORECASE)]
    if template_hits:
        impact = 20
        risk_score += impact
        findings.append(
            ForensicFinding(
                category="Fabrication Signals",
                severity="high",
                title="Unedited Template or AI Boilerplate Detected",
                description="Document appears to contain unedited AI generation phrasing or template placeholders.",
                score_impact=impact,
                evidence_snippet=f"Matched {len(template_hits)} template pattern(s)",
            )
        )

    # 8. Basic lexical statistics
    words = re.findall(r"\b\w+\b", text.lower())
    word_count = len(words)
    unique_ratio = round(len(set(words)) / word_count, 3) if word_count else 0.0
    entropy = _shannon_entropy(text)

    if not findings:
        findings.append(
            ForensicFinding(
                category="Baseline Check",
                severity="info",
                title="No Heuristic Tamper Indicators Triggered",
                description=(
                    "Text passed Unicode obfuscation, timestamp chronology, anti-forensic command, "
                    "and social-engineering heuristic checks."
                ),
                score_impact=0,
                evidence_snippet=f"Words={word_count}, Entropy={entropy} bits",
            )
        )

    risk_score = min(100, max(0, risk_score))
    authenticity_score = 100 - risk_score
    risk_level = _risk_level_from_score(risk_score)

    summary = (
        f"Text analysis completed ({source_type}, {word_count} words). "
        f"Risk Score: {risk_score}/100 ({risk_level}); Authenticity Score: {authenticity_score}/100."
    )

    metrics: Dict[str, object] = {
        "source_type": source_type,
        "char_count": len(text),
        "word_count": word_count,
        "unique_word_ratio": unique_ratio,
        "shannon_entropy_bits": entropy,
        "timestamps_detected": raw_timestamps,
        "notes_provided": bool(notes and notes.strip()),
    }

    return AnalysisResponse(
        analysis_type="text",
        analyzed_at=datetime.now(timezone.utc).isoformat(),
        filename=None,
        risk_score=risk_score,
        authenticity_score=authenticity_score,
        risk_level=risk_level,
        summary=summary,
        hash_verification=hash_result,
        findings=findings,
        metadata=metrics,
    )
