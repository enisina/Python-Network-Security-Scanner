# ==========================================================
# PYTHON NETWORK SECURITY SCANNER
# TEST 5: REPORT GENERATION EVALUATION
# ==========================================================

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from scanner.report_generator import (
    calculate_summary,
    generate_json_report,
    generate_txt_report,
    generate_pdf_report,
    normalize_findings,
)

passed = 0
failed = 0
generated_files = []


def check(condition, description):
    global passed, failed

    if condition:
        passed += 1
        print(f"PASS - {description}")
    else:
        failed += 1
        print(f"FAIL - {description}")


def generate_test_reports(results, report_id):
    """Generate three reports using identical test metadata."""

    scan_time = "2026-12-29T22:00:00+01:00"
    summary = calculate_summary(results)

    json_path = generate_json_report(
        "127.0.0.1",
        results,
        summary,
        scan_time,
        total_scanned=100,
        scan_duration=1.25,
        report_id=report_id
    )

    txt_path = generate_txt_report(
        "127.0.0.1",
        results,
        summary,
        scan_time,
        total_scanned=100,
        scan_duration=1.25,
        report_id=report_id
    )

    pdf_path = generate_pdf_report(
        "127.0.0.1",
        results,
        summary,
        scan_time,
        total_scanned=100,
        scan_duration=1.25,
        report_id=report_id
    )

    generated_files.extend([json_path, txt_path, pdf_path])

    return json_path, txt_path, pdf_path


def test_risk_summary():
    print("\nTEST 1: RISK SUMMARY CALCULATION")
    print("=" * 55)

    findings = [
        {"port": 21, "risk": "HIGH"},
        {"port": 22, "risk": "MEDIUM"},
        {"port": 443, "risk": "LOW"},
        {"port": 9999, "risk": "UNKNOWN"},
        {"port": 3306, "risk": "HIGH"},
        {"port": 8000, "risk": "MEDIUM"},
    ]

    summary = calculate_summary(findings)

    expected = {
        "high": 2,
        "medium": 2,
        "low": 1,
        "unknown": 1
    }

    check(
        summary == expected,
        "All risk categories are counted correctly"
    )

    check(
        sum(summary.values()) == len(findings),
        "Risk summary total matches finding count"
    )

    unknown_test = calculate_summary([
        {"port": 1234, "risk": "UNEXPECTED"}
    ])

    check(
        unknown_test["unknown"] == 1,
        "Unexpected risk values are counted as UNKNOWN"
    )


def test_json_report(json_path, report_id, results):
    print("\nTEST 2: JSON REPORT VALIDATION")
    print("=" * 55)

    check(
        Path(json_path).is_file(),
        "JSON report file exists"
    )

    with open(json_path, "r", encoding="utf-8") as file:
        data = json.load(file)

    check(
        data["project"] == "Python Network Security Scanner",
        "JSON project information is correct"
    )

    check(
        data["report_version"] == "5.0",
        "JSON report version is correct"
    )

    check(
        data["report_id"] == report_id,
        "JSON report ID is correct"
    )

    check(
        data["target"] == "127.0.0.1",
        "JSON target address is correct"
    )

    check(
        data["scan_information"]["total_ports_scanned"] == 100,
        "JSON total scanned ports are correct"
    )

    check(
        data["scan_information"]["total_open_ports"] == len(results),
        "JSON open-port count is correct"
    )

    check(
        data["scan_information"]["scan_duration_seconds"] == 1.25,
        "JSON scan duration is correct"
    )

    check(
        data["risk_summary"] == calculate_summary(results),
        "JSON risk summary matches calculated summary"
    )

    check(
        len(data["findings"]) == len(results),
        "All findings are included in JSON"
    )

    check(
        len(data["methodology"]) > 0 and len(data["limitations"]) > 0,
        "JSON methodology and limitations are included"
    )


def test_txt_report(txt_path, report_id):
    print("\nTEST 3: TXT REPORT VALIDATION")
    print("=" * 55)

    check(
        Path(txt_path).is_file(),
        "TXT report file exists"
    )

    with open(txt_path, "r", encoding="utf-8") as file:
        content = file.read()

    expected_content = [
        "PYTHON NETWORK SECURITY SCANNER",
        "NETWORK SECURITY SCAN REPORT",
        report_id,
        "127.0.0.1",
        "Total Ports Scanned: 100",
        "Total Open Ports: 4",
        "High Risks: 1",
        "Medium Risks: 1",
        "Low Risks: 1",
        "Unknown Risks: 1",
        "DETAILED SECURITY FINDINGS",
        "SCANNING METHODOLOGY",
        "LIMITATIONS AND IMPORTANT NOTES",
        "END OF REPORT"
    ]

    for text in expected_content:
        check(
            text in content,
            f"TXT contains expected content: {text}"
        )

    check(
        "Test FTP evidence" in content,
        "TXT preserves finding evidence"
    )

    check(
        "CONFIRMED" in content,
        "TXT includes detection confidence"
    )

    check(
        "INCONCLUSIVE" in content,
        "TXT includes inconclusive confidence"
    )


def test_pdf_report(pdf_path):
    print("\nTEST 4: PDF REPORT VALIDATION")
    print("=" * 55)

    check(
        Path(pdf_path).is_file(),
        "PDF report file exists"
    )

    with open(pdf_path, "rb") as file:
        content = file.read()

    check(
        content.startswith(b"%PDF-"),
        "PDF contains a valid PDF file signature"
    )

    check(
        content.rstrip().endswith(b"%%EOF"),
        "PDF contains an end-of-file marker"
    )

    check(
        len(content) > 1000,
        "PDF contains a non-trivial report document"
    )


def test_normalization():
    print("\nTEST 5: FINDING NORMALIZATION AND EVIDENCE")
    print("=" * 55)

    findings = normalize_findings([
        {
            "port": 21,
            "risk": "HIGH",
            "evidence": '{"banner": "FTP test banner", "extra": "preserved"}',
            "detection_confidence": "CONFIRMED"
        },
        {
            "port": 443,
            "risk": "LOW"
        }
    ])

    check(
        findings[0]["banner"] == "FTP test banner",
        "JSON-encoded evidence is restored into finding fields"
    )

    check(
        findings[0]["extra"] == "preserved",
        "Additional evidence fields are preserved"
    )

    check(
        findings[1]["detection_confidence"] == "NOT RECORDED",
        "Missing confidence receives the default value"
    )

    check(
        findings[1]["assessment_basis"] == "Not recorded",
        "Missing assessment basis receives the default value"
    )

    check(
        findings[1]["service_detected"] is False,
        "Missing service detection receives the default value"
    )


def test_empty_scan():
    print("\nTEST 6: EMPTY SCAN REPORT GENERATION")
    print("=" * 55)

    report_id = "TEST-EMPTY-REPORT-001"

    json_path, txt_path, pdf_path = generate_test_reports(
        [],
        report_id
    )

    with open(json_path, "r", encoding="utf-8") as file:
        data = json.load(file)

    with open(txt_path, "r", encoding="utf-8") as file:
        content = file.read()

    check(
        data["scan_information"]["total_open_ports"] == 0,
        "Empty JSON report records zero open ports"
    )

    check(
        data["risk_summary"] == {
            "high": 0,
            "medium": 0,
            "low": 0,
            "unknown": 0
        },
        "Empty JSON report contains zero risk counts"
    )

    check(
        "No open ports were detected" in content,
        "Empty TXT report displays the correct message"
    )

    with open(pdf_path, "rb") as file:
        pdf_content = file.read()

    check(
        pdf_content.startswith(b"%PDF-")
        and pdf_content.rstrip().endswith(b"%%EOF"),
        "Empty PDF report is generated successfully"
    )


def main():
    print("\nPYTHON NETWORK SECURITY SCANNER")
    print("TEST 5: REPORT GENERATION EVALUATION")
    print("=" * 55)

    sample_results = [
        {
            "port": 21,
            "service": "FTP",
            "status": "OPEN",
            "risk": "HIGH",
            "description": "FTP test description",
            "recommendation": "Use secure file transfer.",
            "detection_confidence": "CONFIRMED",
            "detection_method": "Application-level probe",
            "service_detected": True,
            "assessment_basis": "Application-level response",
            "risk_assessment_basis": "Preliminary port-associated security heuristic",
            "evidence": "Test FTP evidence",
            "banner": "FTP test banner"
        },
        {
            "port": 22,
            "service": "SSH",
            "status": "OPEN",
            "risk": "MEDIUM",
            "description": "SSH test description",
            "recommendation": "Use strong authentication.",
            "detection_confidence": "INCONCLUSIVE",
            "detection_method": "Port mapping",
            "service_detected": False,
            "evidence": "SSH TCP connection"
        },
        {
            "port": 443,
            "service": "HTTPS",
            "status": "OPEN",
            "risk": "LOW",
            "description": "HTTPS test description",
            "recommendation": "Maintain secure TLS.",
            "detection_confidence": "CONFIRMED",
            "service_detected": True
        },
        {
            "port": 9999,
            "service": "Unknown",
            "status": "OPEN",
            "risk": "UNKNOWN",
            "description": "Unknown service description",
            "recommendation": "Investigate the service."
        }
    ]

    report_id = "TEST-REPORT-001"

    try:
        test_risk_summary()

        json_path, txt_path, pdf_path = generate_test_reports(
            sample_results,
            report_id
        )

        test_json_report(json_path, report_id, sample_results)
        test_txt_report(txt_path, report_id)
        test_pdf_report(pdf_path)
        test_normalization()
        test_empty_scan()

    except Exception as error:
        print("\nUNEXPECTED EVALUATION ERROR:")
        print(type(error).__name__, "-", error)
        raise

    finally:
        print("\nCLEANING UP TEMPORARY TEST REPORTS")

        for path in generated_files:
            try:
                if Path(path).is_file():
                    Path(path).unlink()
                    print("Removed:", Path(path).name)
            except OSError as error:
                print("Could not remove:", path, error)

    print("\n" + "=" * 55)
    print("TEST 5 FINAL RESULTS")
    print("=" * 55)
    print("Passed:", passed)
    print("Failed:", failed)
    print("Total:", passed + failed)

    if failed == 0:
        print("\nALL REPORT GENERATION EVALUATION TESTS PASSED!")
    else:
        print("\nREPORT GENERATION EVALUATION FAILED.")


if __name__ == "__main__":
    main()
