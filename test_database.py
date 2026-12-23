# ==========================================================
# PYTHON NETWORK SECURITY SCANNER
# DATABASE TESTS
# ==========================================================

import tempfile
from pathlib import Path

from database.scanner_database import (
    initialize_database,
    save_scan,
    get_scan_history,
    get_scan_details
)


def run_tests():
    print("\nPYTHON NETWORK SECURITY SCANNER")
    print("SQLITE DATABASE TESTS")
    print("=" * 45)

    with tempfile.TemporaryDirectory() as temporary_folder:

        test_database = Path(temporary_folder) / "test_scanner.db"

        # TEST 1: DATABASE INITIALIZATION
        print("\nTEST 1: DATABASE INITIALIZATION")

        initialize_database(test_database)

        assert test_database.exists()

        print("PASS - SQLite database created")

        # TEST 2: SAVE A SCAN
        print("\nTEST 2: SAVE SCAN AND FINDINGS")

        sample_findings = [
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

        scan_id = save_scan(
            target="127.0.0.1",
            results=sample_findings,
            total_ports_scanned=100,
            scan_duration=1.25,
            db_path=test_database
        )

        assert scan_id.startswith("NSR-")

        print("PASS - Scan record saved")
        print("Generated scan ID:", scan_id)

        # TEST 3: RETRIEVE SCAN HISTORY
        print("\nTEST 3: RETRIEVE SCAN HISTORY")

        history = get_scan_history(
            limit=10,
            db_path=test_database
        )

        assert len(history) == 1
        assert history[0]["target"] == "127.0.0.1"
        assert history[0]["total_ports_scanned"] == 100
        assert history[0]["total_open_ports"] == 3

        print("PASS - Scan history retrieved")
        print("Recorded open ports:", history[0]["total_open_ports"])

        # TEST 4: VERIFY RISK SUMMARY
        print("\nTEST 4: VERIFY RISK SUMMARY")

        assert history[0]["high_count"] == 0
        assert history[0]["medium_count"] == 2
        assert history[0]["low_count"] == 1
        assert history[0]["unknown_count"] == 0

        print("PASS - Risk summary stored correctly")

        # TEST 5: RETRIEVE INDIVIDUAL FINDINGS
        print("\nTEST 5: RETRIEVE SCAN DETAILS")

        details = get_scan_details(
            scan_id,
            db_path=test_database
        )

        assert details is not None
        assert len(details["findings"]) == 3

        recorded_ports = [
            finding["port"] for finding in details["findings"]
        ]

        assert recorded_ports == [22, 80, 443]

        print("PASS - Individual findings retrieved")

        # TEST 6: UNKNOWN SCAN
        print("\nTEST 6: UNKNOWN SCAN LOOKUP")

        missing_scan = get_scan_details(
            "INVALID-SCAN-ID",
            db_path=test_database
        )

        assert missing_scan is None

        print("PASS - Unknown scan handled correctly")

    print("\n" + "=" * 45)
    print("ALL DATABASE TESTS PASSED SUCCESSFULLY!")
    print("=" * 45)


if __name__ == "__main__":
    run_tests()
