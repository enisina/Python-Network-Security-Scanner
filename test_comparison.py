import os
import tempfile

from database.scanner_database import (
    save_scan,
    compare_scans,
    get_scan_analytics
)


def run_tests():
    print("\nNETWORK SECURITY SCANNER")
    print("SCAN COMPARISON AND ANALYTICS TESTS")
    print("=" * 50)

    with tempfile.TemporaryDirectory() as folder:
        db_path = os.path.join(folder, "comparison_test.db")

        older_findings = [
            {
                "port": 22,
                "service": "SSH",
                "status": "OPEN",
                "risk": "MEDIUM"
            },
            {
                "port": 80,
                "service": "HTTP",
                "status": "OPEN",
                "risk": "MEDIUM"
            },
            {
                "port": 3306,
                "service": "MySQL",
                "status": "OPEN",
                "risk": "HIGH"
            }
        ]

        newer_findings = [
            {
                "port": 22,
                "service": "SSH",
                "status": "OPEN",
                "risk": "LOW"
            },
            {
                "port": 443,
                "service": "HTTPS",
                "status": "OPEN",
                "risk": "LOW"
            },
            {
                "port": 3306,
                "service": "MySQL",
                "status": "OPEN",
                "risk": "HIGH"
            }
        ]

        older_id = save_scan(
            "127.0.0.1",
            older_findings,
            total_ports_scanned=100,
            scan_duration=1.5,
            db_path=db_path
        )

        newer_id = save_scan(
            "127.0.0.1",
            newer_findings,
            total_ports_scanned=100,
            scan_duration=1.2,
            db_path=db_path
        )

        print("\nTEST 1: SCAN COMPARISON")

        comparison = compare_scans(
            older_id,
            newer_id,
            db_path=db_path
        )

        summary = comparison["summary"]

        assert summary["older_open_ports"] == 3
        assert summary["newer_open_ports"] == 3
        assert summary["newly_detected_count"] == 1
        assert summary["no_longer_detected_count"] == 1
        assert summary["unchanged_count"] == 2
        assert summary["risk_changes_count"] == 1

        assert comparison["newly_detected_ports"][0]["port"] == 443
        assert comparison["no_longer_detected_ports"][0]["port"] == 80
        assert comparison["risk_changes"][0]["port"] == 22

        print("PASS - Newly detected port identified.")
        print("PASS - No-longer-detected port identified.")
        print("PASS - Unchanged ports identified.")
        print("PASS - Risk-level change identified.")

        print("\nTEST 2: HISTORICAL ANALYTICS")

        analytics = get_scan_analytics(
            limit=100,
            db_path=db_path
        )

        assert analytics["scans_analyzed"] == 2
        assert analytics["total_open_ports_across_scans"] == 6
        assert analytics["average_open_ports_per_scan"] == 3
        assert analytics["average_scan_duration_seconds"] == 1.35

        print("PASS - Scan count calculated.")
        print("PASS - Total findings calculated.")
        print("PASS - Average open ports calculated.")
        print("PASS - Average scan duration calculated.")

        print("\nTEST 3: EMPTY DATABASE")

        empty_db = os.path.join(folder, "empty_test.db")

        empty_analytics = get_scan_analytics(db_path=empty_db)

        assert empty_analytics["scans_analyzed"] == 0
        assert empty_analytics["latest_scan"] is None

        print("PASS - Empty database handled correctly.")

        print("\nTEST 4: INVALID SCAN COMPARISON")

        try:
            compare_scans(
                older_id,
                "INVALID-SCAN-ID",
                db_path=db_path
            )
        except ValueError:
            print("PASS - Missing scan handled correctly.")
        else:
            raise AssertionError("Missing scan was not rejected.")

    print("\n" + "=" * 50)
    print("ALL COMPARISON AND ANALYTICS TESTS PASSED!")


if __name__ == "__main__":
    run_tests()
