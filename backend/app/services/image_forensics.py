"""Image forensic heuristic analyzer.

Performs explainable, deterministic forensic checks without external APIs:
1. SHA-256 cryptographic hash verification.
2. File magic-byte signature validation (detects spoofed file extensions).
3. EXIF & PNG metadata inspection (camera make/model, editing software, AI tags, timestamps).
4. Lightweight Error Level Analysis (ELA) via JPEG recompression residual variance.
"""

from datetime import datetime, timezone
import io
import os
import statistics
from typing import Any, Dict, List, Optional

from PIL import ExifTags, Image, ImageChops, ImageStat, UnidentifiedImageError

from app.schemas import AnalysisResponse, ForensicFinding, RiskLevel
from app.services.hashing import compute_sha256_bytes, verify_sha256

# Known editing tools and AI image generation software signatures
EDITING_SOFTWARE_SIGNATURES = (
    "photoshop",
    "adobe",
    "gimp",
    "lightroom",
    "canva",
    "snapseed",
    "picsart",
    "pixelmator",
    "affinity",
    "corel",
    "paint.net",
    "facetune",
    "meitu",
)

AI_GENERATOR_SIGNATURES = (
    "midjourney",
    "stable diffusion",
    "automatic1111",
    "comfyui",
    "dall-e",
    "dall·e",
    "firefly",
    "novelai",
    "invokeai",
    "leonardo",
    "sdxl",
    "flux",
)


def _detect_magic_format(data: bytes) -> str:
    """Identify true image container format from leading magic bytes."""
    if data.startswith(b"\xff\xd8\xff"):
        return "JPEG"
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "PNG"
    if data.startswith((b"GIF87a", b"GIF89a")):
        return "GIF"
    if len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "WEBP"
    if data.startswith(b"BM"):
        return "BMP"
    if data.startswith((b"II*\x00", b"MM\x00*")):
        return "TIFF"
    return "UNKNOWN"


def _safe_str(value: Any) -> str:
    """Convert Pillow EXIF values (including IFDRational or bytes) to safe strings."""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace").strip("\x00 ")
    return str(value).strip()


def _extract_metadata(img: Image.Image) -> Dict[str, Any]:
    """Extract human-readable EXIF and container metadata from a PIL Image."""
    extracted: Dict[str, Any] = {}

    # 1. Extract PNG / container text info (excluding raw binary ICC/EXIF blobs)
    for key, val in (img.info or {}).items():
        if key.lower() in {"exif", "icc_profile", "photoshop", "xmp"}:
            extracted[f"container_{key.lower()}_present"] = True
            continue
        if isinstance(val, (str, int, float, bool)):
            extracted[str(key)] = val

    # 2. Extract EXIF tags (top-level IFD0 + Exif sub-IFD + GPS IFD presence)
    exif = img.getexif()
    if exif:
        for tag_id, value in exif.items():
            tag_name = ExifTags.TAGS.get(tag_id, f"Tag_{tag_id}")
            extracted[str(tag_name)] = _safe_str(value)

        try:
            exif_ifd = exif.get_ifd(ExifTags.IFD.Exif)
            for tag_id, value in exif_ifd.items():
                tag_name = ExifTags.TAGS.get(tag_id, f"ExifTag_{tag_id}")
                extracted[str(tag_name)] = _safe_str(value)
        except Exception:
            pass

        try:
            gps_ifd = exif.get_ifd(ExifTags.IFD.GPSInfo)
            if gps_ifd:
                extracted["GPSInfoPresent"] = True
        except Exception:
            pass

    return extracted


def _parse_exif_datetime(raw: Optional[str]) -> Optional[datetime]:
    """Parse standard EXIF timestamp 'YYYY:MM:DD HH:MM:SS' if valid."""
    if not raw:
        return None
    for fmt in ("%Y:%m:%d %H:%M:%S", "%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S"):
        try:
            return datetime.strptime(raw.strip()[:19], fmt)
        except ValueError:
            continue
    return None


def _compute_ela_metrics(img: Image.Image) -> Dict[str, float]:
    """Compute lightweight Error Level Analysis (ELA) metrics via JPEG recompression.

    When an authentic JPEG is edited and re-saved, spliced regions often exhibit
    different recompression residuals compared to surrounding areas. We measure
    both the global residual mean and the spread (max-to-median ratio) across a 4x4 grid.
    """
    rgb_img = img.convert("RGB")
    buffer = io.BytesIO()
    rgb_img.save(buffer, format="JPEG", quality=90)
    buffer.seek(0)
    with Image.open(buffer) as resaved:
        diff = ImageChops.difference(rgb_img, resaved.convert("RGB"))

    stat = ImageStat.Stat(diff)
    global_mean = sum(stat.mean) / 3.0
    global_stddev = sum(stat.stddev) / 3.0

    width, height = rgb_img.size
    block_means: List[float] = []
    if width >= 16 and height >= 16:
        step_x = max(1, width // 4)
        step_y = max(1, height // 4)
        for row in range(4):
            for col in range(4):
                left = col * step_x
                upper = row * step_y
                right = width if col == 3 else (col + 1) * step_x
                lower = height if row == 3 else (row + 1) * step_y
                crop = diff.crop((left, upper, right, lower))
                crop_stat = ImageStat.Stat(crop)
                block_means.append(sum(crop_stat.mean) / 3.0)

    median_block = statistics.median(block_means) if block_means else global_mean
    max_block = max(block_means) if block_means else global_mean
    regional_anomaly_ratio = (
        round(max_block / max(median_block, 0.25), 2) if block_means else 1.0
    )

    return {
        "ela_global_mean": round(global_mean, 3),
        "ela_global_stddev": round(global_stddev, 3),
        "ela_max_block_mean": round(max_block, 3),
        "ela_median_block_mean": round(median_block, 3),
        "ela_regional_ratio": regional_anomaly_ratio,
    }


def _risk_level_from_score(score: int) -> RiskLevel:
    if score >= 75:
        return "Critical"
    if score >= 50:
        return "High"
    if score >= 25:
        return "Medium"
    return "Low"


def analyze_image_bytes(
    data: bytes,
    filename: str = "evidence_image",
    expected_sha256: Optional[str] = None,
) -> AnalysisResponse:
    """Run all forensic heuristics on uploaded image bytes and return a scored report."""
    findings: List[ForensicFinding] = []
    risk_score = 0

    # 1. Cryptographic SHA-256 verification
    computed_hash = compute_sha256_bytes(data)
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
                    "The computed SHA-256 digest does not match the expected reference hash. "
                    "Chain-of-custody integrity is broken; the file was modified or corrupted."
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
                description="Uploaded image matches the expected reference SHA-256 hash exactly.",
                score_impact=0,
                evidence_snippet=computed_hash,
            )
        )

    # 2. Magic-byte signature check vs declared file extension
    magic_format = _detect_magic_format(data)
    ext = os.path.splitext(filename)[1].lower().lstrip(".")
    ext_normalized = "JPEG" if ext in {"jpg", "jpeg"} else ext.upper()
    if magic_format != "UNKNOWN" and ext_normalized and magic_format != ext_normalized:
        impact = 25
        risk_score += impact
        findings.append(
            ForensicFinding(
                category="File Signature",
                severity="high",
                title="Extension vs. Magic-Byte Mismatch",
                description=(
                    f"Filename ends with '.{ext}' but binary header identifies as {magic_format}. "
                    "Attackers sometimes rename files to evade basic filters."
                ),
                score_impact=impact,
                evidence_snippet=f"Extension={ext_normalized}, MagicBytes={magic_format}",
            )
        )

    # 3. Decode image using Pillow
    try:
        with Image.open(io.BytesIO(data)) as img:
            img.load()
            width, height = img.size
            pil_format = img.format or magic_format
            color_mode = img.mode
            metadata_tags = _extract_metadata(img)
            ela_metrics = _compute_ela_metrics(img)
    except (UnidentifiedImageError, OSError) as exc:
        raise ValueError(f"Unable to decode uploaded file as a valid image: {exc}") from exc

    # 4. Inspect metadata & EXIF indicators
    software_fields = [
        str(metadata_tags[k])
        for k in metadata_tags
        if k.lower() in {
            "software",
            "processingsoftware",
            "creator",
            "parameters",
            "comment",
            "description",
            "imagedescription",
            "usercomment",
        }
    ]
    combined_software = " | ".join(software_fields).lower()

    matched_ai = [sig for sig in AI_GENERATOR_SIGNATURES if sig in combined_software]
    if matched_ai:
        impact = 40
        risk_score += impact
        findings.append(
            ForensicFinding(
                category="AI Provenance",
                severity="critical",
                title="AI Image Generator Signature Detected",
                description=(
                    "Embedded metadata references a generative AI tool or prompt parameter block."
                ),
                score_impact=impact,
                evidence_snippet=f"Matched signature(s): {', '.join(matched_ai)}",
            )
        )

    matched_editors = [sig for sig in EDITING_SOFTWARE_SIGNATURES if sig in combined_software]
    if matched_editors:
        impact = 28
        risk_score += impact
        findings.append(
            ForensicFinding(
                category="EXIF Metadata",
                severity="high",
                title="Image Editing Software Tag Found",
                description=(
                    "Metadata indicates this image was processed or exported using photo-editing software."
                ),
                score_impact=impact,
                evidence_snippet=f"Software tag: {' | '.join(software_fields)[:120]}",
            )
        )

    # Check if camera EXIF is missing on JPEG files (common after scrubbing or re-saving)
    has_camera_info = any(k in metadata_tags for k in ("Make", "Model", "DateTimeOriginal"))
    if pil_format == "JPEG" and not has_camera_info:
        impact = 15
        risk_score += impact
        findings.append(
            ForensicFinding(
                category="EXIF Metadata",
                severity="medium",
                title="Missing Camera EXIF Metadata",
                description=(
                    "JPEG image lacks camera Make, Model, and DateTimeOriginal tags. "
                    "This can indicate metadata stripping, screenshot capture, or social-media re-encoding."
                ),
                score_impact=impact,
                evidence_snippet="Make=None, Model=None, DateTimeOriginal=None",
            )
        )
    elif has_camera_info:
        findings.append(
            ForensicFinding(
                category="EXIF Metadata",
                severity="info",
                title="Camera Capture Metadata Present",
                description="Image retains hardware capture attributes from an imaging device.",
                score_impact=0,
                evidence_snippet=(
                    f"Make={metadata_tags.get('Make', 'N/A')}, "
                    f"Model={metadata_tags.get('Model', 'N/A')}"
                ),
            )
        )

    # Timestamp consistency check
    dt_orig = _parse_exif_datetime(metadata_tags.get("DateTimeOriginal"))
    dt_mod = _parse_exif_datetime(metadata_tags.get("DateTime"))
    if dt_orig and dt_mod and dt_mod < dt_orig:
        impact = 20
        risk_score += impact
        findings.append(
            ForensicFinding(
                category="Timestamp Analysis",
                severity="high",
                title="EXIF Timestamp Chronology Anomaly",
                description=(
                    "File modification DateTime precedes DateTimeOriginal, suggesting clock tampering "
                    "or manual EXIF editing."
                ),
                score_impact=impact,
                evidence_snippet=f"Original={dt_orig.isoformat()} > Modified={dt_mod.isoformat()}",
            )
        )

    # 5. Error Level Analysis (ELA) regional variance check
    ela_ratio = ela_metrics["ela_regional_ratio"]
    ela_mean = ela_metrics["ela_global_mean"]
    if ela_ratio >= 2.6 and ela_metrics["ela_max_block_mean"] >= 2.0:
        impact = 22
        risk_score += impact
        findings.append(
            ForensicFinding(
                category="ELA Compression",
                severity="high",
                title="Localized Recompression Anomaly (ELA)",
                description=(
                    "One image quadrant shows significantly higher JPEG recompression error than "
                    "the median region, which can occur when content is spliced or locally retouched."
                ),
                score_impact=impact,
                evidence_snippet=(
                    f"MaxBlock={ela_metrics['ela_max_block_mean']}, "
                    f"MedianBlock={ela_metrics['ela_median_block_mean']}, Ratio={ela_ratio}x"
                ),
            )
        )
    elif ela_mean > 12.0:
        impact = 10
        risk_score += impact
        findings.append(
            ForensicFinding(
                category="ELA Compression",
                severity="medium",
                title="Elevated Global Compression Residual",
                description=(
                    "High overall recompression residual suggests aggressive prior compression or heavy filtering."
                ),
                score_impact=impact,
                evidence_snippet=f"ELA Global Mean={ela_mean}",
            )
        )
    else:
        findings.append(
            ForensicFinding(
                category="ELA Compression",
                severity="info",
                title="Uniform Recompression Profile",
                description="4x4 regional Error Level Analysis did not detect stark localized compression spikes.",
                score_impact=0,
                evidence_snippet=f"ELA Mean={ela_mean}, Regional Ratio={ela_ratio}x",
            )
        )

    # 6. Resolution sanity check
    if width < 200 or height < 200:
        impact = 8
        risk_score += impact
        findings.append(
            ForensicFinding(
                category="Structural Check",
                severity="low",
                title="Low Resolution Artifact",
                description="Very small image dimensions reduce reliability of pixel-level forensic inspection.",
                score_impact=impact,
                evidence_snippet=f"{width}x{height}px",
            )
        )

    risk_score = min(100, max(0, risk_score))
    authenticity_score = 100 - risk_score
    risk_level = _risk_level_from_score(risk_score)

    summary = (
        f"Image analysis completed for '{filename}' ({pil_format}, {width}x{height}). "
        f"Risk Score: {risk_score}/100 ({risk_level}); Authenticity Score: {authenticity_score}/100."
    )

    return AnalysisResponse(
        analysis_type="image",
        analyzed_at=datetime.now(timezone.utc).isoformat(),
        filename=filename,
        risk_score=risk_score,
        authenticity_score=authenticity_score,
        risk_level=risk_level,
        summary=summary,
        hash_verification=hash_result,
        findings=findings,
        metadata={
            "format": pil_format,
            "magic_bytes_format": magic_format,
            "dimensions": f"{width}x{height}",
            "width": width,
            "height": height,
            "color_mode": color_mode,
            "file_size_bytes": len(data),
            "ela_metrics": ela_metrics,
            "exif_and_tags": metadata_tags,
        },
    )
