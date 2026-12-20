import csv
import io
import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List

DB_PATH = Path(__file__).resolve().parent.parent / "ag_src_history.db"


def _conn() -> sqlite3.Connection:
    c = sqlite3.connect(str(DB_PATH))
    c.row_factory = sqlite3.Row
    return c


def init_db() -> None:
    with _conn() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                package TEXT NOT NULL,
                ecosystem TEXT NOT NULL,
                escalated INTEGER NOT NULL,
                s_dns INTEGER NOT NULL,
                e_evade REAL NOT NULL,
                delta_total REAL NOT NULL,
                verdict TEXT NOT NULL,
                guarddog_baseline TEXT NOT NULL,
                latency_ms REAL NOT NULL,
                report_json TEXT NOT NULL
            )
            """
        )


def save_scan(report: Dict) -> int:
    init_db()
    rec = report["stage2_reconciliation"]
    ts = datetime.now(timezone.utc).isoformat()
    with _conn() as conn:
        cur = conn.execute(
            """
            INSERT INTO scans (
                timestamp, package, ecosystem, escalated, s_dns,
                e_evade, delta_total, verdict, guarddog_baseline,
                latency_ms, report_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                ts,
                report["package"],
                report["ecosystem"],
                int(bool(rec["escalated"])),
                int(rec["S_dns"]),
                float(rec["ce_twp"]["E_evade"]),
                float(rec["delta_total"]),
                rec["verdict"],
                report.get("guarddog_baseline", "UNKNOWN"),
                float(report.get("latency_ms", 0.0)),
                json.dumps(report),
            ),
        )
        return int(cur.lastrowid)


def list_scans(limit: int = 50) -> List[Dict]:
    init_db()
    with _conn() as conn:
        rows = conn.execute(
            """
            SELECT id, timestamp, package, ecosystem, escalated, s_dns,
                   e_evade, delta_total, verdict, guarddog_baseline, latency_ms
            FROM scans ORDER BY id DESC LIMIT ?
            """,
            (limit,),
        ).fetchall()
    return [dict(r) for r in rows]


def export_csv(limit: int = 500) -> str:
    rows = list_scans(limit=limit)
    buf = io.StringIO()
    cols = [
        "id", "timestamp", "package", "ecosystem", "escalated", "s_dns",
        "e_evade", "delta_total", "verdict", "guarddog_baseline", "latency_ms",
    ]
    writer = csv.DictWriter(buf, fieldnames=cols)
    writer.writeheader()
    writer.writerows(rows)
    return buf.getvalue()
