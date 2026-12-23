# ==========================================================
# PYTHON NETWORK SECURITY SCANNER
# SQLITE DATABASE MODULE
# Version 2.0
# ==========================================================

import json
import sqlite3
from pathlib import Path
from datetime import datetime, timezone


# Database is stored inside the project's database folder.
PROJECT_ROOT = Path(__file__).resolve().parent.parent
DATABASE_FOLDER = PROJECT_ROOT / "database"
DEFAULT_DATABASE = DATABASE_FOLDER / "scanner_history.db"


def get_connection(db_path=None):
    """Open a connection to the scanner database."""

    path = Path(db_path) if db_path else DEFAULT_DATABASE
    path.parent.mkdir(parents=True, exist_ok=True)

    connection = sqlite3.connect(str(path))
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")

    return connection


def initialize_database(db_path=None):
    """Create the scan history and scan findings tables."""

    connection = get_connection(db_path)

    try:
        connection.executescript("""
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id TEXT NOT NULL UNIQUE,
                target TEXT NOT NULL,
                scanned_at TEXT NOT NULL,
                total_ports_scanned INTEGER NOT NULL DEFAULT 0,
                total_open_ports INTEGER NOT NULL DEFAULT 0,
                scan_duration_seconds REAL,
                high_count INTEGER NOT NULL DEFAULT 0,
                medium_count INTEGER NOT NULL DEFAULT 0,
                low_count INTEGER NOT NULL DEFAULT 0,
                unknown_count INTEGER NOT NULL DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS scan_findings (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_record_id INTEGER NOT NULL,
                port INTEGER NOT NULL,
                service TEXT,
                status TEXT,
                risk_level TEXT NOT NULL DEFAULT 'UNKNOWN',
                description TEXT,
                recommendation TEXT,
                evidence TEXT,
                FOREIGN KEY (scan_record_id)
                    REFERENCES scans(id)
                    ON DELETE CASCADE
            );

            CREATE INDEX IF NOT EXISTS idx_scans_scanned_at
                ON scans(scanned_at);

            CREATE INDEX IF NOT EXISTS idx_findings_scan_record
                ON scan_findings(scan_record_id);

            CREATE INDEX IF NOT EXISTS idx_findings_risk
                ON scan_findings(risk_level);
        """)

        connection.commit()

    finally:
        connection.close()


def _get_value(item, *keys, default=None):
    """Read the first available key from a finding dictionary."""

    for key in keys:
        if key in item and item[key] is not None:
            return item[key]

    return default


def _normalize_risk(value):
    """Normalize risk labels for consistent database storage."""

    risk = str(value or "UNKNOWN").strip().upper()

    aliases = {
        "CRITICAL": "HIGH",
        "INFORMATIONAL": "UNKNOWN",
        "INFO": "UNKNOWN"
    }

    risk = aliases.get(risk, risk)

    if risk not in ("HIGH", "MEDIUM", "LOW", "UNKNOWN"):
        return "UNKNOWN"

    return risk


def save_scan(
    target,
    results,
    total_ports_scanned=None,
    scan_duration=None,
    scanned_at=None,
    db_path=None
):
    """
    Save one completed scan and its findings.

    Returns the unique scan ID.
    """

    initialize_database(db_path)

    findings = list(results or [])

    if total_ports_scanned is None:
        total_ports_scanned = 0

    total_ports_scanned = int(total_ports_scanned)

    if total_ports_scanned < 0:
        raise ValueError("Total ports scanned cannot be negative.")

    if scan_duration is not None:
        scan_duration = float(scan_duration)

        if scan_duration < 0:
            raise ValueError("Scan duration cannot be negative.")

    if scanned_at is None:
        scanned_at = datetime.now(timezone.utc).isoformat()

    summary = {
        "HIGH": 0,
        "MEDIUM": 0,
        "LOW": 0,
        "UNKNOWN": 0
    }

    normalized_findings = []

    for finding in findings:
        if not isinstance(finding, dict):
            raise TypeError("Each finding must be a dictionary.")

        port = int(_get_value(finding, "port", default=0))

        if not 1 <= port <= 65535:
            raise ValueError(f"Invalid port number: {port}")

        risk = _normalize_risk(
            _get_value(finding, "risk_level", "risk", default="UNKNOWN")
        )

        summary[risk] += 1

        normalized_findings.append({
            "port": port,
            "service": _get_value(finding, "service", default="Unknown"),
            "status": _get_value(finding, "status", default="OPEN"),
            "risk_level": risk,
            "description": _get_value(
                finding, "description", "reason", default=""
            ),
            "recommendation": _get_value(
                finding, "recommendation", default=""
            ),
            "evidence": json.dumps(finding, default=str)
        })

    scan_id = (
        "NSR-" + datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S-%f")
    )

    connection = get_connection(db_path)

    try:
        cursor = connection.cursor()

        cursor.execute("""
            INSERT INTO scans (
                scan_id,
                target,
                scanned_at,
                total_ports_scanned,
                total_open_ports,
                scan_duration_seconds,
                high_count,
                medium_count,
                low_count,
                unknown_count
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            scan_id,
            str(target),
            scanned_at,
            total_ports_scanned,
            len(normalized_findings),
            scan_duration,
            summary["HIGH"],
            summary["MEDIUM"],
            summary["LOW"],
            summary["UNKNOWN"]
        ))

        scan_record_id = cursor.lastrowid

        for finding in normalized_findings:
            cursor.execute("""
                INSERT INTO scan_findings (
                    scan_record_id,
                    port,
                    service,
                    status,
                    risk_level,
                    description,
                    recommendation,
                    evidence
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                scan_record_id,
                finding["port"],
                finding["service"],
                finding["status"],
                finding["risk_level"],
                finding["description"],
                finding["recommendation"],
                finding["evidence"]
            ))

        connection.commit()
        return scan_id

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()


def get_scan_history(limit=50, db_path=None):
    """Return the most recent scans, newest first."""

    if not isinstance(limit, int) or limit < 1:
        raise ValueError("History limit must be a positive integer.")

    initialize_database(db_path)
    connection = get_connection(db_path)

    try:
        rows = connection.execute("""
            SELECT *
            FROM scans
            ORDER BY scanned_at DESC, id DESC
            LIMIT ?
        """, (limit,)).fetchall()

        return [dict(row) for row in rows]

    finally:
        connection.close()


def get_scan_details(scan_id, db_path=None):
    """Return one scan and all its recorded findings."""

    initialize_database(db_path)
    connection = get_connection(db_path)

    try:
        scan = connection.execute("""
            SELECT *
            FROM scans
            WHERE scan_id = ?
        """, (scan_id,)).fetchone()

        if scan is None:
            return None

        findings = connection.execute("""
            SELECT port, service, status, risk_level,
                   description, recommendation, evidence
            FROM scan_findings
            WHERE scan_record_id = ?
            ORDER BY port
        """, (scan["id"],)).fetchall()

        return {
            "scan": dict(scan),
            "findings": [dict(row) for row in findings]
        }

    finally:
        connection.close()


def compare_scans(first_scan_id, second_scan_id, db_path=None):
    """
    Compare two scans of the same target.

    The first scan is treated as the older scan.
    The second scan is treated as the newer scan.
    """

    if first_scan_id == second_scan_id:
        raise ValueError("Please select two different scans.")

    first_data = get_scan_details(first_scan_id, db_path)
    second_data = get_scan_details(second_scan_id, db_path)

    if first_data is None:
        raise ValueError("The older scan was not found.")

    if second_data is None:
        raise ValueError("The newer scan was not found.")

    first_scan = first_data["scan"]
    second_scan = second_data["scan"]

    if first_scan["target"] != second_scan["target"]:
        raise ValueError(
            "Only scans of the same target can be compared."
        )

    old_findings = {
        int(item["port"]): item
        for item in first_data["findings"]
    }

    new_findings = {
        int(item["port"]): item
        for item in second_data["findings"]
    }

    old_ports = set(old_findings)
    new_ports = set(new_findings)

    newly_detected = []
    no_longer_detected = []
    unchanged = []
    risk_changes = []

    for port in sorted(new_ports - old_ports):
        newly_detected.append(new_findings[port])

    for port in sorted(old_ports - new_ports):
        no_longer_detected.append(old_findings[port])

    for port in sorted(old_ports & new_ports):
        old_item = old_findings[port]
        new_item = new_findings[port]

        old_risk = _normalize_risk(old_item["risk_level"])
        new_risk = _normalize_risk(new_item["risk_level"])

        unchanged.append({
            "port": port,
            "service": new_item["service"],
            "risk": new_risk
        })

        if old_risk != new_risk:
            risk_changes.append({
                "port": port,
                "service": new_item["service"],
                "old_risk": old_risk,
                "new_risk": new_risk
            })

    return {
        "older_scan": first_scan,
        "newer_scan": second_scan,
        "newly_detected_ports": newly_detected,
        "no_longer_detected_ports": no_longer_detected,
        "unchanged_ports": unchanged,
        "risk_changes": risk_changes,
        "summary": {
            "older_open_ports": len(old_ports),
            "newer_open_ports": len(new_ports),
            "newly_detected_count": len(newly_detected),
            "no_longer_detected_count": len(no_longer_detected),
            "unchanged_count": len(unchanged),
            "risk_changes_count": len(risk_changes)
        }
    }


def get_scan_analytics(limit=100, db_path=None):
    """
    Calculate summary statistics from recent scan history.

    Risk totals represent findings across scans, not unique ports.
    """

    if not isinstance(limit, int) or limit < 1:
        raise ValueError("Analytics limit must be a positive integer.")

    initialize_database(db_path)
    connection = get_connection(db_path)

    try:
        scans = connection.execute("""
            SELECT *
            FROM scans
            ORDER BY scanned_at DESC, id DESC
            LIMIT ?
        """, (limit,)).fetchall()

        scans = [dict(row) for row in scans]

        if not scans:
            return {
                "scans_analyzed": 0,
                "total_open_ports_across_scans": 0,
                "average_open_ports_per_scan": 0,
                "average_scan_duration_seconds": 0,
                "risk_totals": {
                    "HIGH": 0,
                    "MEDIUM": 0,
                    "LOW": 0,
                    "UNKNOWN": 0
                },
                "latest_scan": None
            }

        count = len(scans)

        total_open = sum(
            scan["total_open_ports"] for scan in scans
        )

        durations = [
            scan["scan_duration_seconds"]
            for scan in scans
            if scan["scan_duration_seconds"] is not None
        ]

        risk_totals = {
            "HIGH": sum(scan["high_count"] for scan in scans),
            "MEDIUM": sum(scan["medium_count"] for scan in scans),
            "LOW": sum(scan["low_count"] for scan in scans),
            "UNKNOWN": sum(scan["unknown_count"] for scan in scans)
        }

        average_duration = (
            sum(durations) / len(durations)
            if durations else 0
        )

        return {
            "scans_analyzed": count,
            "total_open_ports_across_scans": total_open,
            "average_open_ports_per_scan": round(total_open / count, 2),
            "average_scan_duration_seconds": round(average_duration, 2),
            "risk_totals": risk_totals,
            "latest_scan": scans[0]
        }

    finally:
        connection.close()


if __name__ == "__main__":
    initialize_database()
    print("SQLite database initialized successfully.")
    print(f"Database location: {DEFAULT_DATABASE}")
