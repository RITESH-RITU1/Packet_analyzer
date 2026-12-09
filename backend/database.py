import sqlite3
from pathlib import Path
from typing import Any, Dict, List, Optional


def get_connection(db_path: Path) -> sqlite3.Connection:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def init_db(db_path: Path) -> None:
    conn = get_connection(db_path)
    try:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS analyses (
                id TEXT PRIMARY KEY,
                filename TEXT NOT NULL,
                created_at TEXT NOT NULL,
                status TEXT NOT NULL,
                workers INTEGER NOT NULL,
                packet_count INTEGER,
                alert_count INTEGER,
                report_path TEXT,
                error_summary TEXT
            )
            """
        )
        # Mark any orphaned RUNNING/QUEUED jobs from a prior crash as FAILED
        conn.execute(
            "UPDATE analyses SET status = 'FAILED', error_summary = 'Interrupted by server restart' "
            "WHERE status IN ('QUEUED', 'RUNNING')"
        )
        conn.commit()
    finally:
        conn.close()


def insert_analysis(db_path: Path, row: Dict[str, Any]) -> None:
    conn = get_connection(db_path)
    try:
        conn.execute(
            """
            INSERT INTO analyses (id, filename, created_at, status, workers, packet_count, alert_count, report_path, error_summary)
            VALUES (:id, :filename, :created_at, :status, :workers, :packet_count, :alert_count, :report_path, :error_summary)
            """,
            row,
        )
        conn.commit()
    finally:
        conn.close()


def update_analysis(db_path: Path, analysis_id: str, **fields: Any) -> None:
    if not fields:
        return
    cols = ", ".join(f"{k} = :{k}" for k in fields)
    fields["id"] = analysis_id
    conn = get_connection(db_path)
    try:
        conn.execute(f"UPDATE analyses SET {cols} WHERE id = :id", fields)
        conn.commit()
    finally:
        conn.close()


def get_analysis(db_path: Path, analysis_id: str) -> Optional[Dict[str, Any]]:
    conn = get_connection(db_path)
    try:
        cur = conn.execute("SELECT * FROM analyses WHERE id = ?", (analysis_id,))
        row = cur.fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def list_analyses(db_path: Path) -> List[Dict[str, Any]]:
    conn = get_connection(db_path)
    try:
        cur = conn.execute(
            "SELECT * FROM analyses WHERE status != 'DELETING' ORDER BY created_at DESC"
        )
        return [dict(r) for r in cur.fetchall()]
    finally:
        conn.close()


def delete_analysis_row(db_path: Path, analysis_id: str) -> None:
    conn = get_connection(db_path)
    try:
        conn.execute("DELETE FROM analyses WHERE id = ?", (analysis_id,))
        conn.commit()
    finally:
        conn.close()
