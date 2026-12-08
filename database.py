"""SQLite persistence for SENTINEL X analysis history."""

from __future__ import annotations

import os
import sqlite3
from datetime import datetime, timezone

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "sentinel.db")


def _connect() -> sqlite3.Connection:
    connection = sqlite3.connect(DB_PATH, timeout=10)
    connection.row_factory = sqlite3.Row
    return connection


def init_db() -> None:
    connection = _connect()
    try:
        with connection:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS analyses (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    module TEXT NOT NULL,
                    input_preview TEXT NOT NULL,
                    risk_score INTEGER NOT NULL,
                    classification TEXT NOT NULL,
                    summary TEXT NOT NULL,
                    anomalous_events INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL
                )
                """
            )
            connection.execute(
                "CREATE INDEX IF NOT EXISTS idx_analyses_created ON analyses(created_at DESC)"
            )
    finally:
        connection.close()


def record_analysis(module: str, input_preview: str, result: dict) -> int:
    preview = " ".join(str(input_preview or "").split())
    if len(preview) > 150:
        preview = preview[:147] + "..."

    summary = " ".join(str(result.get("explanation", "")).split())
    if len(summary) > 400:
        summary = summary[:397] + "..."

    anomalous = int(result.get("anomalous_events", 0) or 0)
    created_at = datetime.now(timezone.utc).isoformat(timespec="seconds")

    connection = _connect()
    try:
        with connection:
            cursor = connection.execute(
                """
                INSERT INTO analyses
                    (module, input_preview, risk_score, classification, summary,
                     anomalous_events, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    module,
                    preview,
                    int(result.get("risk_score", 0)),
                    str(result.get("classification", "Safe")),
                    summary,
                    anomalous,
                    created_at,
                ),
            )
            return int(cursor.lastrowid)
    finally:
        connection.close()


def get_recent(limit: int = 8) -> list[dict]:
    limit = max(1, min(int(limit), 50))
    connection = _connect()
    try:
        rows = connection.execute(
            """
            SELECT id, module, input_preview, risk_score, classification,
                   summary, anomalous_events, created_at
            FROM analyses
            ORDER BY id DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
    finally:
        connection.close()
    return [dict(row) for row in rows]


def _overall_status(total: int, recent: list[dict]) -> dict:
    if total == 0:
        return {
            "label": "Standby",
            "level": "neutral",
            "detail": "No analyses yet. Run a message, URL, or network scan to begin.",
        }

    recent_sample = recent[:10]
    high = sum(1 for item in recent_sample if item["classification"] == "High Risk")
    suspicious = sum(1 for item in recent_sample if item["classification"] == "Suspicious")
    anomalies = sum(int(item["anomalous_events"] or 0) for item in recent_sample)

    if high:
        return {
            "label": "Elevated",
            "level": "high",
            "detail": (
                f"{high} high-risk finding(s) in the latest {len(recent_sample)} "
                "analyses. Review recent activity."
            ),
        }
    if suspicious or anomalies:
        return {
            "label": "Guarded",
            "level": "medium",
            "detail": (
                f"{suspicious} suspicious finding(s) and {anomalies} network "
                "anomaly event(s) in recent analyses."
            ),
        }
    return {
        "label": "Secure",
        "level": "low",
        "detail": (
            f"No high-risk findings in the latest {len(recent_sample)} analyses. "
            "Continue monitoring."
        ),
    }


def get_stats() -> dict:
    connection = _connect()
    try:
        total = connection.execute("SELECT COUNT(*) FROM analyses").fetchone()[0]
        threats = connection.execute(
            "SELECT COUNT(*) FROM analyses WHERE classification = 'High Risk'"
        ).fetchone()[0]
        suspicious = connection.execute(
            "SELECT COUNT(*) FROM analyses WHERE classification = 'Suspicious'"
        ).fetchone()[0]
        anomalies = connection.execute(
            "SELECT COALESCE(SUM(anomalous_events), 0) FROM analyses"
        ).fetchone()[0]
    finally:
        connection.close()

    recent = get_recent(10)
    return {
        "total_analyses": int(total),
        "threats": int(threats),
        "suspicious": int(suspicious),
        "network_anomalies": int(anomalies),
        "status": _overall_status(int(total), recent),
    }
