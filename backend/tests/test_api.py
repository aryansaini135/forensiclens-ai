"""Integration and unit tests for ForensicLens AI FastAPI backend."""

import hashlib
import io

from fastapi.testclient import TestClient
from PIL import Image, PngImagePlugin
import pytest

from app import database
from app.main import app


@pytest.fixture(autouse=True)
def isolated_db(tmp_path, monkeypatch):
    """Use a fresh temporary SQLite DB for every test."""
    db_file = tmp_path / "test_forensics.db"
    monkeypatch.setenv("DB_PATH", str(db_file))
    database.init_db(seed_demo_data=False)
    yield


client = TestClient(app)


def _make_png_bytes(software: str | None = None) -> bytes:
    img = Image.new("RGB", (240, 240), color=(30, 80, 140))
    info = PngImagePlugin.PngInfo()
    if software:
        info.add_text("Software", software)
    buf = io.BytesIO()
    img.save(buf, format="PNG", pnginfo=info)
    return buf.getvalue()


def test_health_endpoint():
    res = client.get("/health")
    assert res.status_code == 200
    body = res.json()
    assert body["status"] == "ok"
    assert body["service"] == "ForensicLens AI"


def test_cors_allows_all_origins():
    res = client.get("/health", headers={"Origin": "https://example.vercel.app"})
    assert res.status_code == 200
    assert res.headers.get("access-control-allow-origin") == "*"


def test_case_crud_and_verification():
    sample_text = "Auth log 2026-04-01 09:15:00 user=admin status=success"
    digest = hashlib.sha256(sample_text.encode("utf-8")).hexdigest()

    create_res = client.post(
        "/api/cases",
        json={
            "evidence_id": "EV-TEST-01",
            "case_number": "CASE-999",
            "evidence_type": "System Log",
            "notes": "Captured from server A",
            "sha256_hash": digest,
        },
    )
    assert create_res.status_code == 201
    created = create_res.json()
    item_id = created["id"]

    list_res = client.get("/api/cases", params={"search": "CASE-999"})
    assert list_res.status_code == 200
    assert len(list_res.json()) == 1

    verify_ok = client.post(f"/api/cases/{item_id}/verify-text", json={"text": sample_text})
    assert verify_ok.status_code == 200
    assert verify_ok.json()["matched"] is True

    verify_bad = client.post(f"/api/cases/{item_id}/verify-text", json={"text": sample_text + " tampered"})
    assert verify_bad.status_code == 200
    assert verify_bad.json()["matched"] is False

    del_res = client.delete(f"/api/cases/{item_id}")
    assert del_res.status_code == 204
    assert client.get(f"/api/cases/{item_id}").status_code == 404


def test_image_analysis_detects_editor_and_extension_mismatch():
    png_bytes = _make_png_bytes(software="Adobe Photoshop 2025")
    expected_hash = hashlib.sha256(png_bytes).hexdigest()

    res = client.post(
        "/api/analyze/image",
        files={"file": ("spoofed_photo.jpg", png_bytes, "image/jpeg")},
        data={"expected_sha256": expected_hash},
    )
    assert res.status_code == 200
    data = res.json()
    assert data["hash_verification"]["status"] == "matched"
    assert data["risk_score"] >= 50
    titles = [f["title"] for f in data["findings"]]
    assert "Extension vs. Magic-Byte Mismatch" in titles
    assert "Image Editing Software Tag Found" in titles


def test_text_analysis_scores_suspicious_vs_clean():
    clean = client.post(
        "/api/analyze/text",
        json={"text": "2026-04-01 08:00:00 Backup completed normally.", "source_type": "system_log"},
    )
    assert clean.status_code == 200
    assert clean.json()["risk_score"] < 25

    suspicious = client.post(
        "/api/analyze/text",
        json={
            "text": (
                "2026-04-02 10:00:00 wevtutil cl Security\n"
                "2026-04-01 08:00:00 URGENT wire transfer immediately; backdated record\u200b"
            ),
            "source_type": "system_log",
        },
    )
    assert suspicious.status_code == 200
    body = suspicious.json()
    assert body["risk_score"] >= 70
    assert body["risk_level"] in ("High", "Critical")
