"""SQLite persistence layer for ForensicLens AI case evidence items.

Uses Python's built-in sqlite3 module so the backend runs with zero external
database setup both locally and on Render.
"""

from datetime import datetime, timezone
import os
import sqlite3
from typing import List, Optional

from app.schemas import CaseItem, CaseItemCreate


def get_db_path() -> str:
    """Return configured SQLite database file path."""
    return os.getenv("DB_PATH", "forensic_lens.db")


def _connect() -> sqlite3.Connection:
    conn = sqlite3.connect(get_db_path())
    conn.row_factory = sqlite3.Row
    return conn


def init_db(seed_demo_data: bool = True) -> None:
    """Create database tables if missing and optionally seed starter demo items."""
    db_dir = os.path.dirname(get_db_path())
    if db_dir:
        os.makedirs(db_dir, exist_ok=True)
    with _connect() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS case_items (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                evidence_id TEXT NOT NULL UNIQUE,
                case_number TEXT NOT NULL,
                evidence_type TEXT NOT NULL,
                notes TEXT NOT NULL DEFAULT '',
                sha256_hash TEXT NOT NULL,
                risk_score INTEGER,
                authenticity_score INTEGER,
                created_at TEXT NOT NULL,
                verified_count INTEGER NOT NULL DEFAULT 0,
                last_verified_at TEXT
            )
            """
        )

        if seed_demo_data:
            count = conn.execute("SELECT COUNT(*) FROM case_items").fetchone()[0]
            if count == 0:
                now = datetime.now(timezone.utc).isoformat()
                demo_rows = [
                    (
                        "EV-2026-001",
                        "CASE-2026-104",
                        "Image",
                        "CCTV frame extracted from lobby terminal #2; awaiting EXIF and ELA verification.",
                        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                        15,
                        85,
                        now,
                    ),
                    (
                        "EV-2026-002",
                        "CASE-2026-104",
                        "System Log",
                        "Auth log excerpt flagged during incident triage for possible timestamp gap.",
                        "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824",
                        52,
                        48,
                        now,
                    ),
                ]
                conn.executemany(
                    """
                    INSERT INTO case_items (
                        evidence_id, case_number, evidence_type, notes,
                        sha256_hash, risk_score, authenticity_score, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    demo_rows,
                )
        conn.commit()


def _row_to_case_item(row: sqlite3.Row) -> CaseItem:
    return CaseItem(
        id=row["id"],
        evidence_id=row["evidence_id"],
        case_number=row["case_number"],
        evidence_type=row["evidence_type"],
        notes=row["notes"],
        sha256_hash=row["sha256_hash"],
        risk_score=row["risk_score"],
        authenticity_score=row["authenticity_score"],
        created_at=row["created_at"],
        verified_count=row["verified_count"],
        last_verified_at=row["last_verified_at"],
    )


def list_case_items(search: Optional[str] = None) -> List[CaseItem]:
    """Return all case items ordered newest-first, optionally filtered by text."""
    with _connect() as conn:
        if search and search.strip():
            term = f"%{search.strip()}%"
            rows = conn.execute(
                """
                SELECT * FROM case_items
                WHERE evidence_id LIKE ?
                   OR case_number LIKE ?
                   OR evidence_type LIKE ?
                   OR notes LIKE ?
                   OR sha256_hash LIKE ?
                ORDER BY id DESC
                """,
                (term, term, term, term, term),
            ).fetchall()
        else:
            rows = conn.execute("SELECT * FROM case_items ORDER BY id DESC").fetchall()
    return [_row_to_case_item(r) for r in rows]


def get_case_item(item_id: int) -> Optional[CaseItem]:
    """Fetch a single case item by integer primary key."""
    with _connect() as conn:
        row = conn.execute("SELECT * FROM case_items WHERE id = ?", (item_id,)).fetchone()
    return _row_to_case_item(row) if row else None


def create_case_item(payload: CaseItemCreate) -> CaseItem:
    """Insert a new case evidence item and return the persisted record."""
    now = datetime.now(timezone.utc).isoformat()
    clean_hash = payload.sha256_hash.strip().lower()
    with _connect() as conn:
        cursor = conn.execute(
            """
            INSERT INTO case_items (
                evidence_id, case_number, evidence_type, notes,
                sha256_hash, risk_score, authenticity_score, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                payload.evidence_id.strip(),
                payload.case_number.strip(),
                payload.evidence_type.strip(),
                payload.notes.strip(),
                clean_hash,
                payload.risk_score,
                payload.authenticity_score,
                now,
            ),
        )
        conn.commit()
        new_id = cursor.lastrowid
        row = conn.execute("SELECT * FROM case_items WHERE id = ?", (new_id,)).fetchone()
    return _row_to_case_item(row)


def record_verification(item_id: int) -> Optional[CaseItem]:
    """Increment verification count and update timestamp on a case item."""
    now = datetime.now(timezone.utc).isoformat()
    with _connect() as conn:
        conn.execute(
            """
            UPDATE case_items
            SET verified_count = verified_count + 1,
                last_verified_at = ?
            WHERE id = ?
            """,
            (now, item_id),
        )
        conn.commit()
        row = conn.execute("SELECT * FROM case_items WHERE id = ?", (item_id,)).fetchone()
    return _row_to_case_item(row) if row else None


def delete_case_item(item_id: int) -> bool:
    """Delete a case item by ID; returns True if a row was removed."""
    with _connect() as conn:
        cursor = conn.execute("DELETE FROM case_items WHERE id = ?", (item_id,))
        conn.commit()
        return cursor.rowcount > 0
