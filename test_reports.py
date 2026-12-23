import json
import os

from scanner.report_generator import (
    calculate_summary,
    generate_reports
)


def test_risk_summary():
    """Verify that risk categories are counted correctly."""

    print("\nTEST 1: RISK SUMMARY")
    print("=" * 45)

    sample_results = [
        {"port": 21, "risk": "HIGH"},
        {"port": 22, "risk": "MEDIUM"},
        {"port": 443, "risk": "LOW"},
        {"port": 9999, "risk": "UNKNOWN"},
        {"port": 3306, "risk": "HIGH"},
    ]

    summary = calculate_summary(sample_results)

    assert summary == {
        "high": 2,
        "medium": 1,
        "low": 1,
        "unknown": 1
    }

    print("PASS - All risk categories counted correctly")


def test_report_generation():
    """Verify that JSON and TXT reports are generated correctly."""

    print("\nTEST 2: JSON AND TXT REPORT GENERATION")
    print("=" * 45)

    sample_results = [
        {
            "port": 21,
            "service": "FTP",
            "status": "OPEN",
            "risk": "HIGH",
            "description": "FTP service detected",
            "recommendation": "Disable FTP if not required."
        },
        {
            "port": 443,
            "service": "HTTPS",
            "status": "OPEN",
            "risk": "LOW",
            "description": "HTTPS service detected",
            "recommendation": "Maintain secure configuration."
        }
    ]

    json_path = None
    txt_path = None

    try:
        json_path, txt_path = generate_reports(
            "127.0.0.1",
            sample_results,
            total_scanned=100,
            scan_duration=1.25
        )

        assert os.path.exists(json_path)
        assert os.path.exists(txt_path)

        with open(json_path, "r", encoding="utf-8") as file:
            report_data = json.load(file)

        assert report_data["target"] == "127.0.0.1"
        assert report_data["scan_information"]["total_ports_scanned"] == 100
        assert report_data["scan_information"]["total_open_ports"] == 2
        assert report_data["scan_information"]["scan_duration_seconds"] == 1.25
        assert report_data["risk_summary"]["high"] == 1
        assert report_data["risk_summary"]["low"] == 1
        assert report_data["report_id"]

        with open(txt_path, "r", encoding="utf-8") as file:
            text_report = file.read()

        assert "PYTHON NETWORK SECURITY SCANNER" in text_report
        assert "127.0.0.1" in text_report
        assert "Total Ports Scanned: 100" in text_report
        assert "FTP" in text_report

        print("PASS - JSON report generated and verified")
        print("PASS - TXT report generated and verified")
        print("PASS - Scan information and findings verified")

    finally:
        # Remove only the temporary reports created by this test.
        for path in (json_path, txt_path):
            if path and os.path.exists(path):
                os.remove(path)


def main():
    print("\nPYTHON NETWORK SECURITY SCANNER")
    print("REPORT GENERATOR TESTS")
    print("=" * 45)

    test_risk_summary()
    test_report_generation()

    print("\n" + "=" * 45)
    print("ALL REPORT TESTS PASSED SUCCESSFULLY!")
    print("=" * 45)


if __name__ == "__main__":
    main()
