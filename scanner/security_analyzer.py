# ==========================================================
# PYTHON NETWORK SECURITY SCANNER
# ADVANCED SECURITY RISK ANALYZER
# Version 3.0
# ==========================================================

# Risk classifications are preliminary indicators.
# They are based on conventional port-associated services,
# not confirmed vulnerabilities.

SECURITY_RULES = {

    21: {
        "risk": "HIGH",
        "description": (
            "FTP is commonly configured without encryption. "
            "Credentials and transferred data may be exposed "
            "if the service does not use a secure configuration."
        ),
        "recommendation": (
            "Prefer SFTP or properly configured FTPS. "
            "Disable anonymous access and restrict permitted users."
        )
    },

    22: {
        "risk": "MEDIUM",
        "description": (
            "SSH provides remote command-line access. "
            "Weak authentication or excessive access permissions "
            "could increase security exposure."
        ),
        "recommendation": (
            "Use strong authentication, disable unnecessary accounts, "
            "keep the SSH service updated, and restrict access."
        )
    },

    23: {
        "risk": "HIGH",
        "description": (
            "Telnet normally transmits communication without encryption. "
            "Credentials and session data may be exposed."
        ),
        "recommendation": (
            "Disable Telnet where possible and use SSH for "
            "secure remote administration."
        )
    },

    25: {
        "risk": "MEDIUM",
        "description": (
            "SMTP is used for sending email. Its security depends "
            "on authentication, relay restrictions, encryption, "
            "and server configuration."
        ),
        "recommendation": (
            "Require appropriate authentication, configure secure "
            "transport, and prevent unauthorized mail relaying."
        )
    },

    53: {
        "risk": "MEDIUM",
        "description": (
            "DNS provides domain name resolution. An improperly "
            "configured DNS service may expose unnecessary information "
            "or allow unauthorized queries or transfers."
        ),
        "recommendation": (
            "Restrict zone transfers, review recursion settings, "
            "and allow DNS queries only as required."
        )
    },

    80: {
        "risk": "MEDIUM",
        "description": (
            "HTTP provides web communication without transport "
            "encryption by default. Sensitive information sent "
            "over an unprotected connection may be exposed."
        ),
        "recommendation": (
            "Use HTTPS, redirect HTTP traffic where appropriate, "
            "and keep the web application updated."
        )
    },

    110: {
        "risk": "HIGH",
        "description": (
            "POP3 is used to retrieve email. Standard POP3 "
            "communication may transmit credentials and messages "
            "without encryption."
        ),
        "recommendation": (
            "Use POP3 over TLS where required, enforce strong "
            "authentication, and disable insecure access."
        )
    },

    143: {
        "risk": "MEDIUM",
        "description": (
            "IMAP allows users to access email stored on a server. "
            "Unencrypted connections may expose credentials "
            "and email contents."
        ),
        "recommendation": (
            "Require IMAP over TLS, enforce strong authentication, "
            "and restrict unnecessary access."
        )
    },

    443: {
        "risk": "LOW",
        "description": (
            "HTTPS normally provides encrypted web communication. "
            "However, an open HTTPS port does not confirm that "
            "the application or TLS configuration is secure."
        ),
        "recommendation": (
            "Maintain valid certificates, use supported TLS versions, "
            "and review application security settings."
        )
    },

    3306: {
        "risk": "HIGH",
        "description": (
            "MySQL commonly uses this port for database connections. "
            "Unnecessary network exposure could increase the risk "
            "of unauthorized database access."
        ),
        "recommendation": (
            "Restrict database connections to trusted systems, "
            "use strong authentication, and keep MySQL updated."
        )
    },

    3389: {
        "risk": "HIGH",
        "description": (
            "Remote Desktop provides remote access to Windows systems. "
            "Unrestricted exposure may increase the risk of "
            "unauthorized access."
        ),
        "recommendation": (
            "Restrict access through firewall rules, use strong "
            "authentication and Network Level Authentication, "
            "and keep Windows updated."
        )
    },

    5000: {
        "risk": "MEDIUM",
        "description": (
            "Port 5000 is sometimes used by development frameworks "
            "and application servers. Development configurations "
            "may expose debugging or testing functionality."
        ),
        "recommendation": (
            "Disable debugging in production, use a production-ready "
            "server, and restrict unnecessary network access."
        )
    },

    8000: {
        "risk": "MEDIUM",
        "description": (
            "Port 8000 is commonly used by alternative HTTP servers "
            "and development applications. The actual security "
            "depends on the application and its configuration."
        ),
        "recommendation": (
            "Review the application, disable unnecessary development "
            "features, and restrict access to trusted users."
        )
    }
}


# ----------------------------------------------------------
# GENERAL ASSESSMENT NOTE
# ----------------------------------------------------------

def get_assessment_note():
    """Explain the limitations of port-based risk assessment."""

    return (
        "Risk classifications are preliminary indicators based on "
        "conventional port-associated services. They do not confirm "
        "vulnerabilities. Actual service configuration, software "
        "version, encryption and access controls require further "
        "investigation."
    )


# ----------------------------------------------------------
# ANALYZE ONE PORT
# ----------------------------------------------------------

def analyze_port(port):
    """
    Return the preliminary risk classification
    and recommendation associated with a port.
    """

    result = SECURITY_RULES.get(port)

    if result:
        return {
            "risk": result["risk"],
            "description": result["description"],
            "recommendation": result["recommendation"]
        }

    return {
        "risk": "UNKNOWN",
        "description": (
            "No specific security rule is available for this port. "
            "The service and its configuration have not been identified."
        ),
        "recommendation": (
            "Identify the actual running service, investigate its "
            "configuration, and review whether the port needs "
            "to remain accessible."
        )
    }


# ----------------------------------------------------------
# ANALYZE SERVICE IDENTIFICATION EVIDENCE
# ----------------------------------------------------------

def assess_service_identification(item):
    """
    Assess the available service-identification evidence.

    This assessment is separate from the security risk level.
    """

    if item.get("service_detected") is True:

        return {
            "detection_confidence": "CONFIRMED",
            "assessment_basis": "Application-level response",
            "identification_note": (
                "An application-level response was received. "
                "The service identification is supported by "
                "the recorded detection evidence."
            )
        }

    if "service_detected" in item:

        return {
            "detection_confidence": "INCONCLUSIVE",
            "assessment_basis": "Port-based assumption",
            "identification_note": (
                "The TCP port was open, but the application-level "
                "probe did not confirm the service. The displayed "
                "service name is based on a conventional port mapping."
            )
        }

    return {
        "detection_confidence": "NOT ASSESSED",
        "assessment_basis": "Legacy port-based identification",
        "identification_note": (
            "This result does not contain application-level "
            "detection metadata. Service identification is based "
            "on the information available in the original scan."
        )
    }


# ----------------------------------------------------------
# ANALYZE ALL OPEN PORTS
# ----------------------------------------------------------

def analyze_open_ports(open_ports):
    """
    Analyze open ports while preserving scanner evidence.

    Existing finding fields are retained.
    """

    analyzed_results = []

    for item in open_ports:

        port = item["port"]

        security_info = analyze_port(port)

        identification_info = assess_service_identification(item)

        analyzed_item = item.copy()

        analyzed_item.update(security_info)
        analyzed_item.update(identification_info)

        analyzed_item["risk_assessment_basis"] = (
            "Preliminary port-associated security heuristic"
        )

        analyzed_item["risk_assessment_note"] = get_assessment_note()

        analyzed_results.append(analyzed_item)

    return analyzed_results


# ----------------------------------------------------------
# DISPLAY RISK SUMMARY
# ----------------------------------------------------------

def display_risk_summary(results):
    """Display the security risk summary."""

    high = 0
    medium = 0
    low = 0
    unknown = 0

    for item in results:

        if item["risk"] == "HIGH":
            high += 1

        elif item["risk"] == "MEDIUM":
            medium += 1

        elif item["risk"] == "LOW":
            low += 1

        else:
            unknown += 1

    print("\nSECURITY RISK SUMMARY")
    print("=" * 45)

    print("High risks:", high)
    print("Medium risks:", medium)
    print("Low risks:", low)
    print("Unknown risks:", unknown)

    print("=" * 45)

    print("\nSERVICE IDENTIFICATION SUMMARY")

    confirmed = sum(
        1 for item in results
        if item.get("detection_confidence") == "CONFIRMED"
    )

    inconclusive = sum(
        1 for item in results
        if item.get("detection_confidence") == "INCONCLUSIVE"
    )

    not_assessed = len(results) - confirmed - inconclusive

    print("Confirmed services:", confirmed)
    print("Inconclusive services:", inconclusive)
    print("Not assessed:", not_assessed)

    print("\nASSESSMENT LIMITATION")
    print(get_assessment_note())


# ==========================================================
# END OF ADVANCED SECURITY ANALYZER
# ==========================================================
