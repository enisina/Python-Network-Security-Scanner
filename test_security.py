from scanner.security_analyzer import analyze_port, analyze_open_ports


def test_port_risk_classifications():
    """Check the expected risk level for common ports."""

    expected_results = {
        21: "HIGH",
        22: "MEDIUM",
        23: "HIGH",
        80: "MEDIUM",
        443: "LOW",
        3306: "HIGH",
        3389: "HIGH",
    }

    print("\nTEST 1: PORT RISK CLASSIFICATIONS")
    print("=" * 45)

    for port, expected_risk in expected_results.items():
        result = analyze_port(port)
        actual_risk = result["risk"]

        assert actual_risk == expected_risk, (
            f"Port {port}: expected {expected_risk}, got {actual_risk}"
        )

        print(f"PASS - Port {port}: {actual_risk}")


def test_unknown_port():
    """Check how an unknown port is classified."""

    print("\nTEST 2: UNKNOWN PORT")
    print("=" * 45)

    result = analyze_port(9999)

    assert result["risk"] == "UNKNOWN"

    print("PASS - Unknown port correctly classified")


def test_multiple_open_ports():
    """Check analysis of multiple open ports."""

    print("\nTEST 3: MULTIPLE OPEN PORTS")
    print("=" * 45)

    open_ports = [
        {"port": 21, "service": "FTP", "status": "OPEN"},
        {"port": 443, "service": "HTTPS", "status": "OPEN"},
        {"port": 3306, "service": "MySQL", "status": "OPEN"},
    ]

    results = analyze_open_ports(open_ports)

    assert len(results) == 3

    print("PASS - Multiple open ports analyzed correctly")


def main():
    print("\nPYTHON NETWORK SECURITY SCANNER")
    print("AUTOMATED SECURITY TESTS")
    print("=" * 45)

    test_port_risk_classifications()
    test_unknown_port()
    test_multiple_open_ports()

    print("\n" + "=" * 45)
    print("ALL TESTS PASSED SUCCESSFULLY!")
    print("=" * 45)


if __name__ == "__main__":
    main()
