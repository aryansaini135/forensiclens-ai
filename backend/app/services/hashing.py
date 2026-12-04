"""Cryptographic SHA-256 hashing and integrity verification helpers.

In digital forensics, a cryptographic hash acts as a digital fingerprint.
Even a single-bit alteration in an image or text file completely changes its
SHA-256 digest (the avalanche effect), proving tampering occurred.
"""

import hashlib
from typing import Optional

from app.schemas import HashVerificationResult


def compute_sha256_bytes(data: bytes) -> str:
    """Compute lowercase hexadecimal SHA-256 digest for raw bytes."""
    return hashlib.sha256(data).hexdigest()


def compute_sha256_text(text: str) -> str:
    """Compute lowercase hexadecimal SHA-256 digest for UTF-8 encoded text."""
    return compute_sha256_bytes(text.encode("utf-8"))


def normalize_sha256(digest: Optional[str]) -> Optional[str]:
    """Normalize and validate an optional user-supplied SHA-256 hex string."""
    if digest is None:
        return None
    cleaned = digest.strip().lower()
    if not cleaned:
        return None
    return cleaned


def verify_sha256(computed_hash: str, expected_hash: Optional[str]) -> HashVerificationResult:
    """Compare a computed SHA-256 digest against an optional expected digest."""
    expected_clean = normalize_sha256(expected_hash)
    if expected_clean is None:
        return HashVerificationResult(
            computed_sha256=computed_hash,
            expected_sha256=None,
            status="not_provided",
        )

    matched = computed_hash.lower() == expected_clean
    return HashVerificationResult(
        computed_sha256=computed_hash,
        expected_sha256=expected_clean,
        status="matched" if matched else "mismatch",
    )
