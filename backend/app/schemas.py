"""Pydantic schemas for ForensicLens AI API requests and responses."""

from typing import Any, Dict, List, Literal, Optional
from pydantic import BaseModel, Field


SeverityLevel = Literal["info", "low", "medium", "high", "critical"]
RiskLevel = Literal["Low", "Medium", "High", "Critical"]
HashStatus = Literal["matched", "mismatch", "not_provided"]


class HealthResponse(BaseModel):
    """Health check response returned by GET /health."""

    status: str = "ok"
    service: str = "ForensicLens AI"
    version: str = "1.0.0"
    timestamp: str


class ForensicFinding(BaseModel):
    """Single explainable indicator detected during forensic analysis."""

    category: str = Field(..., description="Analyzer module category (e.g., EXIF, ELA, Hash, Text).")
    severity: SeverityLevel = Field(..., description="Severity of the indicator.")
    title: str = Field(..., description="Short human-readable finding title.")
    description: str = Field(..., description="Detailed explanation suitable for forensic reporting.")
    score_impact: int = Field(0, ge=0, le=100, description="Points added to overall risk score.")
    evidence_snippet: Optional[str] = Field(
        None, description="Relevant snippet, tag value, or metric supporting the finding."
    )


class HashVerificationResult(BaseModel):
    """SHA-256 cryptographic integrity verification result."""

    computed_sha256: str = Field(..., description="Computed 64-char hex SHA-256 digest.")
    expected_sha256: Optional[str] = Field(
        None, description="Optional reference SHA-256 hash supplied for verification."
    )
    status: HashStatus = Field(..., description="matched, mismatch, or not_provided.")


class AnalysisResponse(BaseModel):
    """Unified forensic analysis output for both image and text evidence."""

    analysis_type: Literal["image", "text"]
    analyzed_at: str
    filename: Optional[str] = None
    risk_score: int = Field(..., ge=0, le=100, description="0 (clean) to 100 (high tamper/risk).")
    authenticity_score: int = Field(..., ge=0, le=100, description="100 - risk_score.")
    risk_level: RiskLevel
    summary: str
    hash_verification: HashVerificationResult
    findings: List[ForensicFinding] = Field(default_factory=list)
    metadata: Dict[str, Any] = Field(default_factory=dict)


class TextAnalysisRequest(BaseModel):
    """Request body for POST /api/analyze/text."""

    text: str = Field(..., min_length=1, max_length=100000, description="Text, log, or statement to inspect.")
    source_type: str = Field(
        "statement",
        description="Context label such as statement, email, system_log, chat_transcript, or document.",
    )
    expected_sha256: Optional[str] = Field(
        None, description="Optional SHA-256 digest to verify integrity against."
    )
    notes: Optional[str] = Field(None, max_length=2000, description="Optional investigator notes.")


class CaseItemCreate(BaseModel):
    """Request body to register a new forensic evidence item in a case."""

    evidence_id: str = Field(..., min_length=2, max_length=64, description="Unique evidence tag (e.g., EV-2026-001).")
    case_number: str = Field(..., min_length=2, max_length=64, description="Parent case ID (e.g., CASE-404).")
    evidence_type: str = Field(..., min_length=2, max_length=64, description="e.g., Image, System Log, Statement.")
    notes: str = Field("", max_length=4000, description="Chain-of-custody or investigator notes.")
    sha256_hash: str = Field(
        ...,
        min_length=64,
        max_length=64,
        pattern=r"^[a-fA-F0-9]{64}$",
        description="64-character SHA-256 hex digest of the evidence artifact.",
    )
    risk_score: Optional[int] = Field(None, ge=0, le=100, description="Optional latest forensic risk score.")
    authenticity_score: Optional[int] = Field(None, ge=0, le=100, description="Optional authenticity score.")


class CaseItem(CaseItemCreate):
    """Stored forensic case item returned by the API."""

    id: int
    created_at: str
    verified_count: int = 0
    last_verified_at: Optional[str] = None


class CaseVerifyTextRequest(BaseModel):
    """Verify raw text against a stored case item's SHA-256 hash."""

    text: str = Field(..., min_length=1)


class CaseVerifyResponse(BaseModel):
    """Response after verifying an artifact against a stored case item's hash."""

    case_item_id: int
    evidence_id: str
    expected_sha256: str
    computed_sha256: str
    matched: bool
    verified_at: str
    message: str
