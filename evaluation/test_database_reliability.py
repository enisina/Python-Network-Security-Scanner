# ==========================================================
# PYTHON NETWORK SECURITY SCANNER
# TEST 6: DATABASE RELIABILITY EVALUATION
# ==========================================================

import json
import sqlite3
import tempfile
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]

if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from database.scanner_database import (
    initialize_database,
    get_connection,
    save_scan,
    get_scan_history,
    get_scan_details,
    compare_scans,
    get_scan_analytics,
)


passed = 0
failed = 0


def check(description, condition):
    global passed, failed

    if condition:
        passed += 1
        print(f"PASS - {description}")
    else:
        failed += 1
        print(f"FAIL - {description}")


def expect_exception(description, exception_type, function):
    global passed, failed

    try:
        function()
    except exception_type:
        passed += 1
        print(f"PASS - {description}")
    except Exception as error:
        failed += 1
        print(
            f"FAIL - {description} "
            f"(unexpected {type(error).__name__}: {error})"
        )
    else:
        failed += 1
        print(f"FAIL - {description} (no exception raised)")


def run_evaluation():

    global passed, failed

    print("\nPYTHON NETWORK SECURITY SCANNER")
    print("TEST 6: DATABASE RELIABILITY EVALUATION")
    print("=" * 60)

    with tempfile.TemporaryDirectory() as temporary_folder:

        test_database = Path(temporary_folder) / "reliability_test.db"

        # --------------------------------------------------
        # TEST 1: DATABASE INITIALIZATION
        # --------------------------------------------------

        print("\nTEST 1: DATABASE INITIALIZATION")
        print("=" * 60)

        initialize_database(test_database)

        check(
            "SQLite database file is created",
            test_database.exists()
        )

        connection = get_connection(test_database)

        try:
            tables = {
                row["name"]
                for row in connection.execute("""
                    SELECT name
                    FROM sqlite_master
                    WHERE type = 'table'
                """).fetchall()
            }

            indexes = {
                row["name"]
                for row in connection.execute("""
                    SELECT name
                    FROM sqlite_master
                    WHERE type = 'index'
                """).fetchall()
            }

            check(
                "Scans table exists",
                "scans" in tables
            )

            check(
                "Scan findings table exists",
                "scan_findings" in tables
            )

            check(
                "Scan date index exists",
                "idx_scans_scanned_at" in indexes
            )

            check(
                "Findings scan-record index exists",
                "idx_findings_scan_record" in indexes
            )

            check(
                "Risk-level index exists",
                "idx_findings_risk" in indexes
            )

            check(
                "SQLite foreign-key enforcement is enabled",
                connection.execute(
                    "PRAGMA foreign_keys"
                ).fetchone()[0] == 1
            )

        finally:
            connection.close()

        # --------------------------------------------------
        # TEST 2: SAVE SCAN AND FINDINGS
        # --------------------------------------------------

        print("\nTEST 2: SAVE SCAN AND FINDINGS")
        print("=" * 60)

        first_findings = [
            {
                "port": 21,
                "service": "FTP",
                "status": "OPEN",
                "risk_level": "HIGH",
                "description": "FTP service detected",
                "recommendation": "Review FTP security",
                "evidence": {
                    "banner": "FTP test banner",
                    "confidence": "CONFIRMED"
                }
            },
            {
                "port": 22,
                "service": "SSH",
                "status": "OPEN",
                "risk_level": "MEDIUM",
                "description": "SSH service detected",
                "recommendation": "Review SSH configuration"
            },
            {
                "port": 80,
                "service": "HTTP",
                "status": "OPEN",
                "risk_level": "MEDIUM",
                "description": "HTTP service detected",
                "recommendation": "Review HTTP security"
            },
            {
                "port": 443,
                "service": "HTTPS",
                "status": "OPEN",
                "risk_level": "LOW",
                "description": "HTTPS service detected",
                "recommendation": "Review TLS configuration"
            }
        ]

        first_scan_id = save_scan(
            target="127.0.0.1",
            results=first_findings,
            total_ports_scanned=100,
            scan_duration=1.50,
            scanned_at="2026-12-29T10:00:00+00:00",
            db_path=test_database
        )

        check(
            "First scan is saved successfully",
            first_scan_id.startswith("NSR-")
        )

        check(
            "Generated scan ID has the expected prefix",
            first_scan_id.startswith("NSR-")
        )

        # --------------------------------------------------
        # TEST 3: SAVE A SECOND SCAN
        # --------------------------------------------------

        print("\nTEST 3: SAVE MULTIPLE SCANS")
        print("=" * 60)

        second_findings = [
            {
                "port": 21,
                "service": "FTP",
                "status": "OPEN",
                "risk_level": "HIGH"
            },
            {
                "port": 22,
                "service": "SSH",
                "status": "OPEN",
                "risk_level": "HIGH"
            },
            {
                "port": 3306,
                "service": "MySQL",
                "status": "OPEN",
                "risk_level": "HIGH"
            }
        ]

        second_scan_id = save_scan(
            target="127.0.0.1",
            results=second_findings,
            total_ports_scanned=100,
            scan_duration=2.50,
            scanned_at="2026-12-29T11:00:00+00:00",
            db_path=test_database
        )

        check(
            "Second scan is saved successfully",
            second_scan_id.startswith("NSR-")
        )

        check(
            "Two scans receive different IDs",
            first_scan_id != second_scan_id
        )

        history = get_scan_history(
            limit=10,
            db_path=test_database
        )

        check(
            "Both scans are stored in the database",
            len(history) == 2
        )

        # --------------------------------------------------
        # TEST 4: RISK SUMMARY STORAGE
        # --------------------------------------------------

        print("\nTEST 4: RISK SUMMARY STORAGE")
        print("=" * 60)

        first_record = next(
            scan for scan in history
            if scan["scan_id"] == first_scan_id
        )

        check(
            "First scan stores the correct HIGH count",
            first_record["high_count"] == 1
        )

        check(
            "First scan stores the correct MEDIUM count",
            first_record["medium_count"] == 2
        )

        check(
            "First scan stores the correct LOW count",
            first_record["low_count"] == 1
        )

        check(
            "First scan stores the correct UNKNOWN count",
            first_record["unknown_count"] == 0
        )

        check(
            "First scan stores the correct number of open findings",
            first_record["total_open_ports"] == 4
        )

        # --------------------------------------------------
        # TEST 5: RISK LABEL NORMALIZATION
        # --------------------------------------------------

        print("\nTEST 5: RISK LABEL NORMALIZATION")
        print("=" * 60)

        normalization_findings = [
            {"port": 1001, "risk_level": "CRITICAL"},
            {"port": 1002, "risk_level": "INFO"},
            {"port": 1003, "risk_level": "INFORMATIONAL"},
            {"port": 1004, "risk_level": "INVALID"},
        ]

        normalization_id = save_scan(
            target="127.0.0.1",
            results=normalization_findings,
            total_ports_scanned=10,
            scanned_at="2026-12-29T09:00:00+00:00",
            db_path=test_database
        )

        normalization_details = get_scan_details(
            normalization_id,
            db_path=test_database
        )

        normalized_risks = {
            item["port"]: item["risk_level"]
            for item in normalization_details["findings"]
        }

        check(
            "CRITICAL is normalized to HIGH",
            normalized_risks[1001] == "HIGH"
        )

        check(
            "INFO is normalized to UNKNOWN",
            normalized_risks[1002] == "UNKNOWN"
        )

        check(
            "INFORMATIONAL is normalized to UNKNOWN",
            normalized_risks[1003] == "UNKNOWN"
        )

        check(
            "Invalid risk labels are normalized to UNKNOWN",
            normalized_risks[1004] == "UNKNOWN"
        )

        # --------------------------------------------------
        # TEST 6: SCAN HISTORY
        # --------------------------------------------------

        print("\nTEST 6: SCAN HISTORY RETRIEVAL")
        print("=" * 60)

        history = get_scan_history(
            limit=10,
            db_path=test_database
        )

        check(
            "Scan history returns all three scans",
            len(history) == 3
        )

        check(
            "Scan history is ordered newest first",
            history[0]["scan_id"] == second_scan_id
        )

        limited_history = get_scan_history(
            limit=1,
            db_path=test_database
        )

        check(
            "History limit restricts returned records",
            len(limited_history) == 1
        )

        # --------------------------------------------------
        # TEST 7: INDIVIDUAL SCAN DETAILS
        # --------------------------------------------------

        print("\nTEST 7: INDIVIDUAL SCAN DETAILS")
        print("=" * 60)

        details = get_scan_details(
            first_scan_id,
            db_path=test_database
        )

        check(
            "Individual scan details are retrieved",
            details is not None
        )

        check(
            "All four findings are retrieved",
            len(details["findings"]) == 4
        )

        recorded_ports = [
            item["port"] for item in details["findings"]
        ]

        check(
            "Findings are ordered by port number",
            recorded_ports == [21, 22, 80, 443]
        )

        check(
            "Scan target is preserved",
            details["scan"]["target"] == "127.0.0.1"
        )

        check(
            "Scan duration is preserved",
            details["scan"]["scan_duration_seconds"] == 1.50
        )

        evidence = json.loads(
            next(
                item["evidence"]
                for item in details["findings"]
                if item["port"] == 21
            )
        )

        check(
            "JSON evidence is preserved",
            evidence["evidence"]["banner"] == "FTP test banner"
        )

        check(
            "Additional finding metadata is preserved",
            evidence["evidence"]["confidence"] == "CONFIRMED"
        )

        # --------------------------------------------------
        # TEST 8: SCAN COMPARISON
        # --------------------------------------------------

        print("\nTEST 8: SCAN COMPARISON")
        print("=" * 60)

        comparison = compare_scans(
            first_scan_id,
            second_scan_id,
            db_path=test_database
        )

        check(
            "Comparison identifies one newly detected port",
            comparison["summary"]["newly_detected_count"] == 1
        )

        check(
            "Newly detected port is 3306",
            comparison["newly_detected_ports"][0]["port"] == 3306
        )

        check(
            "Comparison identifies two no-longer-detected ports",
            comparison["summary"]["no_longer_detected_count"] == 2
        )

        no_longer_ports = {
            item["port"]
            for item in comparison["no_longer_detected_ports"]
        }

        check(
            "No-longer-detected ports are 80 and 443",
            no_longer_ports == {80, 443}
        )

        check(
            "Comparison identifies two unchanged ports",
            comparison["summary"]["unchanged_count"] == 2
        )

        check(
            "Comparison detects one risk-level change",
            comparison["summary"]["risk_changes_count"] == 1
        )

        risk_change = comparison["risk_changes"][0]

        check(
            "SSH risk change is MEDIUM to HIGH",
            (
                risk_change["port"] == 22
                and risk_change["old_risk"] == "MEDIUM"
                and risk_change["new_risk"] == "HIGH"
            )
        )

        # --------------------------------------------------
        # TEST 9: DATABASE ANALYTICS
        # --------------------------------------------------

        print("\nTEST 9: DATABASE ANALYTICS")
        print("=" * 60)

        analytics = get_scan_analytics(
            limit=2,
            db_path=test_database
        )

        check(
            "Analytics processes the requested two scans",
            analytics["scans_analyzed"] == 2
        )

        check(
            "Analytics calculates total open findings correctly",
            analytics["total_open_ports_across_scans"] == 7
        )

        check(
            "Analytics calculates average open findings correctly",
            analytics["average_open_ports_per_scan"] == 3.5
        )

        check(
            "Analytics calculates average scan duration correctly",
            analytics["average_scan_duration_seconds"] == 2.0
        )

        check(
            "Analytics calculates HIGH risk totals correctly",
            analytics["risk_totals"]["HIGH"] == 4
        )

        check(
            "Analytics calculates MEDIUM risk totals correctly",
            analytics["risk_totals"]["MEDIUM"] == 2
        )

        check(
            "Analytics calculates LOW risk totals correctly",
            analytics["risk_totals"]["LOW"] == 1
        )

        check(
            "Analytics calculates UNKNOWN risk totals correctly",
            analytics["risk_totals"]["UNKNOWN"] == 0
        )

        check(
            "Analytics identifies the latest scan",
            analytics["latest_scan"]["scan_id"] == second_scan_id
        )

        # --------------------------------------------------
        # TEST 10: EMPTY SCAN
        # --------------------------------------------------

        print("\nTEST 10: EMPTY SCAN HANDLING")
        print("=" * 60)

        empty_scan_id = save_scan(
            target="127.0.0.1",
            results=[],
            total_ports_scanned=100,
            scan_duration=1.0,
            db_path=test_database
        )

        empty_details = get_scan_details(
            empty_scan_id,
            db_path=test_database
        )

        check(
            "Empty scan is saved successfully",
            empty_details is not None
        )

        check(
            "Empty scan contains no findings",
            len(empty_details["findings"]) == 0
        )

        check(
            "Empty scan records zero open ports",
            empty_details["scan"]["total_open_ports"] == 0
        )

        # --------------------------------------------------
        # TEST 11: INVALID INPUT HANDLING
        # --------------------------------------------------

        print("\nTEST 11: INVALID INPUT HANDLING")
        print("=" * 60)

        expect_exception(
            "Negative total ports scanned is rejected",
            ValueError,
            lambda: save_scan(
                "127.0.0.1", [], total_ports_scanned=-1,
                db_path=test_database
            )
        )

        expect_exception(
            "Negative scan duration is rejected",
            ValueError,
            lambda: save_scan(
                "127.0.0.1", [], scan_duration=-1,
                db_path=test_database
            )
        )

        expect_exception(
            "Port zero is rejected",
            ValueError,
            lambda: save_scan(
                "127.0.0.1",
                [{"port": 0}],
                db_path=test_database
            )
        )

        expect_exception(
            "Port above 65535 is rejected",
            ValueError,
            lambda: save_scan(
                "127.0.0.1",
                [{"port": 65536}],
                db_path=test_database
            )
        )

        expect_exception(
            "Non-numeric port is rejected",
            ValueError,
            lambda: save_scan(
                "127.0.0.1",
                [{"port": "invalid"}],
                db_path=test_database
            )
        )

        expect_exception(
            "Non-dictionary finding is rejected",
            TypeError,
            lambda: save_scan(
                "127.0.0.1",
                ["invalid finding"],
                db_path=test_database
            )
        )

        expect_exception(
            "Zero history limit is rejected",
            ValueError,
            lambda: get_scan_history(
                limit=0,
                db_path=test_database
            )
        )

        expect_exception(
            "Negative history limit is rejected",
            ValueError,
            lambda: get_scan_history(
                limit=-1,
                db_path=test_database
            )
        )

        expect_exception(
            "Zero analytics limit is rejected",
            ValueError,
            lambda: get_scan_analytics(
                limit=0,
                db_path=test_database
            )
        )

        # --------------------------------------------------
        # TEST 12: COMPARISON ERROR HANDLING
        # --------------------------------------------------

        print("\nTEST 12: COMPARISON ERROR HANDLING")
        print("=" * 60)

        expect_exception(
            "Comparing a scan with itself is rejected",
            ValueError,
            lambda: compare_scans(
                first_scan_id,
                first_scan_id,
                db_path=test_database
            )
        )

        expect_exception(
            "Missing older scan is rejected",
            ValueError,
            lambda: compare_scans(
                "INVALID-OLDER-ID",
                second_scan_id,
                db_path=test_database
            )
        )

        expect_exception(
            "Missing newer scan is rejected",
            ValueError,
            lambda: compare_scans(
                first_scan_id,
                "INVALID-NEWER-ID",
                db_path=test_database
            )
        )

        different_target_id = save_scan(
            target="127.0.0.2",
            results=[],
            total_ports_scanned=10,
            db_path=test_database
        )

        expect_exception(
            "Comparing scans of different targets is rejected",
            ValueError,
            lambda: compare_scans(
                first_scan_id,
                different_target_id,
                db_path=test_database
            )
        )

        check(
            "Unknown scan lookup returns None",
            get_scan_details(
                "INVALID-SCAN-ID",
                db_path=test_database
            ) is None
        )

        # --------------------------------------------------
        # TEST 13: TRANSACTION SAFETY
        # --------------------------------------------------

        print("\nTEST 13: TRANSACTION SAFETY")
        print("=" * 60)

        before_count = len(
            get_scan_history(limit=100, db_path=test_database)
        )

        expect_exception(
            "Invalid finding prevents scan saving",
            ValueError,
            lambda: save_scan(
                "127.0.0.1",
                [
                    {"port": 80, "risk_level": "LOW"},
                    {"port": 70000, "risk_level": "HIGH"}
                ],
                total_ports_scanned=100,
                db_path=test_database
            )
        )

        after_count = len(
            get_scan_history(limit=100, db_path=test_database)
        )

        check(
            "Failed scan does not leave a partial scan record",
            before_count == after_count
        )

        # --------------------------------------------------
        # TEST 14: FOREIGN KEY CASCADE
        # --------------------------------------------------

        print("\nTEST 14: FOREIGN KEY CASCADE")
        print("=" * 60)

        connection = get_connection(test_database)

        try:
            scan_record = connection.execute(
                "SELECT id FROM scans WHERE scan_id = ?",
                (first_scan_id,)
            ).fetchone()

            finding_count_before = connection.execute(
                """
                SELECT COUNT(*)
                FROM scan_findings
                WHERE scan_record_id = ?
                """,
                (scan_record["id"],)
            ).fetchone()[0]

            connection.execute(
                "DELETE FROM scans WHERE id = ?",
                (scan_record["id"],)
            )

            connection.commit()

            finding_count_after = connection.execute(
                """
                SELECT COUNT(*)
                FROM scan_findings
                WHERE scan_record_id = ?
                """,
                (scan_record["id"],)
            ).fetchone()[0]

            check(
                "Test scan initially has four associated findings",
                finding_count_before == 4
            )

            check(
                "Deleting scan cascades to its findings",
                finding_count_after == 0
            )

        finally:
            connection.close()

        # --------------------------------------------------
        # TEST 15: PERSISTENCE AFTER REOPENING
        # --------------------------------------------------

        print("\nTEST 15: DATABASE PERSISTENCE")
        print("=" * 60)

        # All database functions open and close their own
        # connections. This performs another fresh read.

        reopened_history = get_scan_history(
            limit=100,
            db_path=test_database
        )

        check(
            "Database records persist after connection reopening",
            len(reopened_history) >= 4
        )

        check(
            "Second scan remains retrievable",
            get_scan_details(
                second_scan_id,
                db_path=test_database
            ) is not None
        )

    # ------------------------------------------------------
    # FINAL RESULTS
    # ------------------------------------------------------

    print("\n" + "=" * 60)
    print("TEST 6 FINAL RESULTS")
    print("=" * 60)

    total = passed + failed

    print(f"Passed: {passed}")
    print(f"Failed: {failed}")
    print(f"Total: {total}")

    if failed == 0:
        print("\nALL DATABASE RELIABILITY EVALUATION TESTS PASSED!")
    else:
        print("\nDATABASE RELIABILITY EVALUATION HAS FAILURES.")

    print("\nTemporary test database removed automatically.")

    return failed == 0


if __name__ == "__main__":
    success = run_evaluation()

    if not success:
        raise SystemExit(1)



