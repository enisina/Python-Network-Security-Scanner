
# ==========================================
# PYTHON NETWORK SECURITY SCANNER
# VERSION 4 - REPORT GENERATION
# ==========================================

from scanner.port_scanner import scan_ports

from scanner.security_analyzer import (
    analyze_open_ports,
    display_risk_summary
)

from scanner.report_generator import generate_reports


def main():

    print("=" * 55)
    print("       PYTHON NETWORK SECURITY SCANNER")
    print("                  VERSION 4")
    print("=" * 55)

    # Scan your own computer only
    target = "127.0.0.1"

    # Ports to scan
    ports = [
        21,
        22,
        23,
        25,
        53,
        80,
        110,
        143,
        443,
        3306,
        3389,
        5000,
        8000
    ]

    # STEP 1: Scan ports
    open_ports = scan_ports(target, ports)

    # STEP 2: Analyze security risks
    security_results = analyze_open_ports(open_ports)

    # STEP 3: Display security report
    print("\nFINAL SECURITY REPORT")
    print("=" * 55)

    if security_results:

        for item in security_results:

            print("\nPort:", item["port"])
            print("Service:", item["service"])
            print("Status:", item["status"])
            print("Risk Level:", item["risk"])

            print("Description:", item["description"])

            print(
                "Recommendation:",
                item["recommendation"]
            )

            print("-" * 55)

    else:

        print("No open ports detected.")

    # STEP 4: Display risk summary
    display_risk_summary(security_results)

    # STEP 5: Generate reports
    generate_reports(target, security_results)

    print("\nNetwork security scan completed!")


if __name__ == "__main__":
    main()