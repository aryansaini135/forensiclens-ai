"""ForensicLens AI - FastAPI backend entry point.

Provides REST endpoints for:
- Health checks (/health)
- Forensic Case Evidence CRUD & SHA-256 hash verification (/api/cases)
- Image metadata/EXIF/ELA heuristic analysis (/api/analyze/image)
- Text/log/statement tamper-indicator scoring (/api/analyze/text)
"""

from contextlib import asynccontextmanager
from datetime import datetime, timezone
import sqlite3
from typing import List, Optional

from fastapi import FastAPI, File, Form, HTTPException, Query, UploadFile, status
from fastapi.middleware.cors import CORSMiddleware

from app import database
from app.schemas import (
    AnalysisResponse,
    CaseItem,
    CaseItemCreate,
    CaseVerifyResponse,
    CaseVerifyTextRequest,
    HealthResponse,
    TextAnalysisRequest,
)
from app.services.hashing import compute_sha256_bytes, compute_sha256_text
from app.services.image_forensics import analyze_image_bytes
from app.services.text_forensics import analyze_text_evidence

MAX_IMAGE_UPLOAD_BYTES = 15 * 1024 * 1024  # 15 MB safeguard


@asynccontextmanager
async def lifespan(_app: FastAPI):
    """Initialize SQLite schema when the server starts."""
    database.init_db(seed_demo_data=True)
    yield


app = FastAPI(
    title="ForensicLens AI API",
    description=(
        "Heuristic digital forensics backend for SHA-256 integrity verification, "
        "image EXIF/ELA inspection, suspicious text tamper scoring, and case evidence management."
    ),
    version="1.0.0",
    lifespan=lifespan,
)

# Enable CORS for all origins so local dev servers and Vercel deployments connect seamlessly.
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/", tags=["System"])
def root() -> dict:
    """Root informational endpoint."""
    return {
        "service": "ForensicLens AI",
        "docs": "/docs",
        "health": "/health",
    }


@app.get("/health", response_model=HealthResponse, tags=["System"])
def health_check() -> HealthResponse:
    """Liveness check endpoint for monitoring, frontend connection status, and Render."""
    return HealthResponse(
        status="ok",
        service="ForensicLens AI",
        version="1.0.0",
        timestamp=datetime.now(timezone.utc).isoformat(),
    )


@app.get("/api/cases", response_model=List[CaseItem], tags=["Case Evidence"])
def get_cases(
    search: Optional[str] = Query(None, description="Filter by evidence ID, case number, type, notes, or hash.")
) -> List[CaseItem]:
    """List forensic case items stored in the evidence database."""
    return database.list_case_items(search=search)


@app.post("/api/cases", response_model=CaseItem, status_code=status.HTTP_201_CREATED, tags=["Case Evidence"])
def create_case(payload: CaseItemCreate) -> CaseItem:
    """Create a new forensic evidence item with its SHA-256 fingerprint."""
    try:
        return database.create_case_item(payload)
    except sqlite3.IntegrityError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Evidence ID '{payload.evidence_id}' already exists.",
        ) from exc


@app.get("/api/cases/{case_item_id}", response_model=CaseItem, tags=["Case Evidence"])
def get_case(case_item_id: int) -> CaseItem:
    """Retrieve a single forensic evidence item by numeric ID."""
    item = database.get_case_item(case_item_id)
    if not item:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Case item not found.")
    return item


@app.delete("/api/cases/{case_item_id}", status_code=status.HTTP_204_NO_CONTENT, tags=["Case Evidence"])
def delete_case(case_item_id: int) -> None:
    """Delete a forensic evidence item by numeric ID."""
    deleted = database.delete_case_item(case_item_id)
    if not deleted:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Case item not found.")


@app.post("/api/cases/{case_item_id}/verify-file", response_model=CaseVerifyResponse, tags=["Case Evidence"])
async def verify_case_file(case_item_id: int, file: UploadFile = File(...)) -> CaseVerifyResponse:
    """Verify an uploaded file's SHA-256 hash against a stored case item."""
    item = database.get_case_item(case_item_id)
    if not item:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Case item not found.")

    raw_bytes = await file.read()
    if not raw_bytes:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Uploaded file is empty.")

    computed = compute_sha256_bytes(raw_bytes)
    matched = computed.lower() == item.sha256_hash.lower()
    updated = database.record_verification(case_item_id)

    return CaseVerifyResponse(
        case_item_id=case_item_id,
        evidence_id=item.evidence_id,
        expected_sha256=item.sha256_hash,
        computed_sha256=computed,
        matched=matched,
        verified_at=(updated.last_verified_at if updated else None) or datetime.now(timezone.utc).isoformat(),
        message=(
            "Integrity verified: SHA-256 digest matches stored evidence record."
            if matched
            else "Integrity alert: SHA-256 digest does NOT match stored evidence record."
        ),
    )


@app.post("/api/cases/{case_item_id}/verify-text", response_model=CaseVerifyResponse, tags=["Case Evidence"])
def verify_case_text(case_item_id: int, payload: CaseVerifyTextRequest) -> CaseVerifyResponse:
    """Verify text evidence against a stored case item's SHA-256 hash."""
    item = database.get_case_item(case_item_id)
    if not item:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Case item not found.")

    computed = compute_sha256_text(payload.text)
    matched = computed.lower() == item.sha256_hash.lower()
    updated = database.record_verification(case_item_id)

    return CaseVerifyResponse(
        case_item_id=case_item_id,
        evidence_id=item.evidence_id,
        expected_sha256=item.sha256_hash,
        computed_sha256=computed,
        matched=matched,
        verified_at=(updated.last_verified_at if updated else None) or datetime.now(timezone.utc).isoformat(),
        message=(
            "Integrity verified: text SHA-256 matches stored evidence record."
            if matched
            else "Integrity alert: text SHA-256 does NOT match stored evidence record."
        ),
    )


@app.post("/api/analyze/image", response_model=AnalysisResponse, tags=["Forensic Analysis"])
async def analyze_image(
    file: UploadFile = File(..., description="Image file (JPEG, PNG, WEBP, GIF, BMP, TIFF)."),
    expected_sha256: Optional[str] = Form(None, description="Optional expected 64-char SHA-256 digest."),
) -> AnalysisResponse:
    """Run EXIF, magic-byte, ELA recompression, and SHA-256 forensics on an uploaded image."""
    raw_bytes = await file.read()
    if not raw_bytes:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Uploaded image file is empty.")
    if len(raw_bytes) > MAX_IMAGE_UPLOAD_BYTES:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail="Image exceeds 15 MB upload limit.",
        )

    if expected_sha256 and expected_sha256.strip():
        cleaned = expected_sha256.strip()
        if len(cleaned) != 64 or not all(c in "0123456789abcdefABCDEF" for c in cleaned):
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="expected_sha256 must be a valid 64-character hexadecimal string.",
            )

    try:
        return analyze_image_bytes(
            data=raw_bytes,
            filename=file.filename or "uploaded_image",
            expected_sha256=expected_sha256,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


@app.post("/api/analyze/text", response_model=AnalysisResponse, tags=["Forensic Analysis"])
def analyze_text(payload: TextAnalysisRequest) -> AnalysisResponse:
    """Run heuristic tamper-indicator, Unicode, timestamp, and SHA-256 forensics on text."""
    if payload.expected_sha256 and payload.expected_sha256.strip():
        cleaned = payload.expected_sha256.strip()
        if len(cleaned) != 64 or not all(c in "0123456789abcdefABCDEF" for c in cleaned):
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="expected_sha256 must be a valid 64-character hexadecimal string.",
            )

    return analyze_text_evidence(
        text=payload.text,
        source_type=payload.source_type,
        expected_sha256=payload.expected_sha256,
        notes=payload.notes,
    )
