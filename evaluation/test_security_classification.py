# ==========================================================
# PYTHON NETWORK SECURITY SCANNER
# TEST 4: SECURITY ANALYSIS AND RISK CLASSIFICATION
# ==========================================================

import io
from contextlib import redirect_stdout

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from scanner.security_analyzer import (
    SECURITY_RULES,
    analyze_port,
    analyze_open_ports,
    assess_service_identification,
    display_risk_summary,
    get_assessment_note,
)


passed = 0
failed = 0


def check(condition, description):
    """Record and display an evaluation result."""

    global passed, failed

    if condition:
        passed += 1
        print(f"PASS - {description}")
    else:
        failed += 1
        print(f"FAIL - {description}")


def test_all_known_port_classifications():
    print("\nTEST 1: ALL KNOWN PORT RISK CLASSIFICATIONS")
    print("=" * 55)

    expected_results = {
        21: "HIGH",
        22: "MEDIUM",
        23: "HIGH",
        25: "MEDIUM",
        53: "MEDIUM",
        80: "MEDIUM",
        110: "HIGH",
        143: "MEDIUM",
        443: "LOW",
        3306: "HIGH",
        3389: "HIGH",
        5000: "MEDIUM",
        8000: "MEDIUM",
    }

    check(
        len(SECURITY_RULES) == len(expected_results),
        "All 13 expected security rules are present"
    )

    for port, expected_risk in expected_results.items():
        result = analyze_port(port)

        check(
            result.get("risk") == expected_risk,
            f"Port {port}: expected {expected_risk}, got {result.get('risk')}"
        )

        check(
            bool(result.get("description")),
            f"Port {port}: description is available"
        )

        check(
            bool(result.get("recommendation")),
            f"Port {port}: recommendation is available"
        )


def test_unknown_port():
    print("\nTEST 2: UNKNOWN PORT CLASSIFICATION")
    print("=" * 55)

    result = analyze_port(9999)

    check(
        result.get("risk") == "UNKNOWN",
        "Unrecognised port receives UNKNOWN classification"
    )

    check(
        bool(result.get("description")),
        "Unknown port has an explanatory description"
    )

    check(
        bool(result.get("recommendation")),
        "Unknown port has an investigation recommendation"
    )


def test_service_identification():
    print("\nTEST 3: SERVICE IDENTIFICATION CONFIDENCE")
    print("=" * 55)

    confirmed = assess_service_identification({
        "port": 80,
        "service_detected": True
    })

    inconclusive = assess_service_identification({
        "port": 8000,
        "service_detected": False
    })

    not_assessed = assess_service_identification({
        "port": 9999
    })

    check(
        confirmed["detection_confidence"] == "CONFIRMED",
        "Application-level response produces CONFIRMED confidence"
    )

    check(
        inconclusive["detection_confidence"] == "INCONCLUSIVE",
        "Unconfirmed application probe produces INCONCLUSIVE confidence"
    )

    check(
        not_assessed["detection_confidence"] == "NOT ASSESSED",
        "Missing detection metadata produces NOT ASSESSED confidence"
    )

    check(
        confirmed["assessment_basis"] == "Application-level response",
        "Confirmed identification has the correct assessment basis"
    )

    check(
        inconclusive["assessment_basis"] == "Port-based assumption",
        "Inconclusive identification has the correct assessment basis"
    )

    check(
        not_assessed["assessment_basis"] == "Legacy port-based identification",
        "Legacy identification has the correct assessment basis"
    )


def test_multiple_open_ports_and_evidence():
    print("\nTEST 4: MULTIPLE OPEN PORTS AND EVIDENCE")
    print("=" * 55)

    open_ports = [
        {
            "port": 21,
            "service": "FTP",
            "status": "OPEN",
            "service_detected": True,
            "evidence": "Test application response"
        },
        {
            "port": 443,
            "service": "HTTPS",
            "status": "OPEN",
            "service_detected": False,
            "evidence": "TCP connection successful"
        },
        {
            "port": 9999,
            "service": "Unknown",
            "status": "OPEN",
            "evidence": "TCP connection successful"
        },
        {
            "port": 8000,
            "service": "HTTP-alt",
            "status": "OPEN",
            "service_detected": False
        }
    ]

    results = analyze_open_ports(open_ports)

    check(
        len(results) == len(open_ports),
        "All input findings are included in the analysis"
    )

    check(
        [item["port"] for item in results]
        == [item["port"] for item in open_ports],
        "Original port order is preserved"
    )

    check(
        results[0]["risk"] == "HIGH"
        and results[1]["risk"] == "LOW"
        and results[2]["risk"] == "UNKNOWN"
        and results[3]["risk"] == "MEDIUM",
        "Multiple ports receive their expected risk classifications"
    )

    check(
        results[0]["detection_confidence"] == "CONFIRMED"
        and results[1]["detection_confidence"] == "INCONCLUSIVE"
        and results[2]["detection_confidence"] == "NOT ASSESSED"
        and results[3]["detection_confidence"] == "INCONCLUSIVE",
        "Multiple findings receive the expected confidence levels"
    )

    check(
        results[0]["evidence"] == "Test application response"
        and results[1]["evidence"] == "TCP connection successful",
        "Original evidence fields are preserved"
    )

    check(
        all(
            item.get("risk_assessment_basis")
            == "Preliminary port-associated security heuristic"
            for item in results
        ),
        "Risk assessment basis is recorded for every finding"
    )

    check(
        all(bool(item.get("risk_assessment_note")) for item in results),
        "Risk assessment limitation note is recorded for every finding"
    )


def test_risk_summary():
    print("\nTEST 5: RISK AND IDENTIFICATION SUMMARY")
    print("=" * 55)

    sample_results = analyze_open_ports([
        {"port": 21, "service_detected": True},
        {"port": 443, "service_detected": False},
        {"port": 9999},
        {"port": 8000, "service_detected": False},
    ])

    output = io.StringIO()

    with redirect_stdout(output):
        display_risk_summary(sample_results)

    summary = output.getvalue()

    expected_lines = [
        "High risks: 1",
        "Medium risks: 1",
        "Low risks: 1",
        "Unknown risks: 1",
        "Confirmed services: 1",
        "Inconclusive services: 2",
        "Not assessed: 1",
    ]

    for line in expected_lines:
        check(
            line in summary,
            f"Summary contains correct result: {line}"
        )


def test_assessment_limitation():
    print("\nTEST 6: RISK ASSESSMENT LIMITATIONS")
    print("=" * 55)

    note = get_assessment_note()

    check(
        "preliminary indicators" in note,
        "Assessment identifies risk levels as preliminary indicators"
    )

    check(
        "do not confirm vulnerabilities" in note,
        "Assessment explicitly states that vulnerabilities are not confirmed"
    )

    check(
        "configuration" in note,
        "Assessment identifies configuration as requiring further investigation"
    )


def test_repeatability():
    print("\nTEST 7: CLASSIFICATION REPEATABILITY")
    print("=" * 55)

    first_run = analyze_open_ports([
        {"port": 21, "service_detected": True},
        {"port": 443, "service_detected": False},
        {"port": 9999},
    ])

    second_run = analyze_open_ports([
        {"port": 21, "service_detected": True},
        {"port": 443, "service_detected": False},
        {"port": 9999},
    ])

    check(
        first_run == second_run,
        "Identical input produces identical analysis results"
    )


def main():
    print("\nPYTHON NETWORK SECURITY SCANNER")
    print("TEST 4: SECURITY ANALYSIS AND RISK CLASSIFICATION")
    print("=" * 55)

    test_all_known_port_classifications()
    test_unknown_port()
    test_service_identification()
    test_multiple_open_ports_and_evidence()
    test_risk_summary()
    test_assessment_limitation()
    test_repeatability()

    print("\n" + "=" * 55)
    print("TEST 4 FINAL RESULTS")
    print("=" * 55)
    print("Passed:", passed)
    print("Failed:", failed)
    print("Total:", passed + failed)

    if failed == 0:
        print("\nALL SECURITY CLASSIFICATION EVALUATION TESTS PASSED!")
    else:
        print("\nSECURITY CLASSIFICATION EVALUATION FAILED.")


if __name__ == "__main__":
    main()

