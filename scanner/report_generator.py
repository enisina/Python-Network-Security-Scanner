# ==========================================================
# PYTHON NETWORK SECURITY SCANNER
# ADVANCED REPORT GENERATOR
# Version 5.0
# JSON + TXT + PDF REPORTS
# ==========================================================

import json
import os

from datetime import datetime
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
    KeepTogether
)


PROJECT_NAME = "Python Network Security Scanner"


def calculate_summary(results):
    """Calculate the number of findings in each risk category."""

    summary = {
        "high": 0,
        "medium": 0,
        "low": 0,
        "unknown": 0
    }

    for item in results:
        risk = str(item.get("risk", "UNKNOWN")).lower()

        if risk in summary:
            summary[risk] += 1
        else:
            summary["unknown"] += 1

    return summary


def get_project_reports_folder():
    """Locate and create the project reports directory."""

    project_folder = os.path.dirname(
        os.path.dirname(os.path.abspath(__file__))
    )

    reports_folder = os.path.join(project_folder, "reports")

    os.makedirs(reports_folder, exist_ok=True)

    return reports_folder


def normalize_finding(item):
    """Normalize findings while preserving available evidence."""

    finding = dict(item)

    raw_evidence = finding.get("evidence")

    if isinstance(raw_evidence, str):
        try:
            parsed = json.loads(raw_evidence)

            if isinstance(parsed, dict):
                for key, value in parsed.items():
                    finding.setdefault(key, value)

        except (json.JSONDecodeError, TypeError):
            pass

    finding.setdefault("detection_confidence", "NOT RECORDED")
    finding.setdefault("assessment_basis", "Not recorded")
    finding.setdefault("risk_assessment_basis", "Not recorded")
    finding.setdefault("detection_method", "Not recorded")
    finding.setdefault("service_detected", False)
    finding.setdefault("banner", None)

    return finding


def normalize_findings(results):
    """Prepare all findings for report generation."""

    return [
        normalize_finding(item)
        for item in results
    ]


def get_methodology():
    return [
        "TCP connection-based port scanning.",
        "Bounded concurrent scanning using a thread pool.",
        "Initial service identification using conventional TCP port mappings.",
        "Limited application-level probes for selected services.",
        "Collection of available service banners and response evidence.",
        "Recording of detection confidence and assessment basis where available.",
        "Preliminary security risk classification based on port-associated rules."
    ]


def get_limitations():
    return [
        "The scanner currently performs TCP scanning only.",
        "Scanning is restricted to the localhost target 127.0.0.1.",
        "Application-level probes are implemented only for selected services.",
        "A port-based service name is an assumption, not confirmed identification.",
        "An unsuccessful application probe does not prove that a service is absent.",
        "A service banner does not independently establish software authenticity or version.",
        "Detection confidence describes the available detection evidence, not vulnerability certainty.",
        "Risk classifications are preliminary indicators, not confirmed vulnerabilities.",
        "An open port does not automatically indicate a security vulnerability.",
        "A closed or unavailable connection may also be affected by firewall filtering.",
        "The scanner does not perform penetration testing or exploit verification."
    ]


def generate_json_report(
    target,
    results,
    summary,
    scan_time,
    total_scanned=None,
    scan_duration=None,
    report_id=None
):
    """Generate a detailed JSON security report."""

    findings = normalize_findings(results)

    report_data = {
        "report_title": "Network Security Scan Report",
        "project": PROJECT_NAME,
        "report_version": "5.0",
        "report_id": report_id,
        "target": target,
        "scan_date": scan_time,

        "scan_information": {
            "scan_type": "Concurrent TCP port scan with limited service probes",
            "total_ports_scanned": total_scanned,
            "total_open_ports": len(findings),
            "scan_duration_seconds": scan_duration
        },

        "risk_summary": summary,
        "findings": findings,
        "methodology": get_methodology(),
        "limitations": get_limitations()
    }

    reports_folder = get_project_reports_folder()

    filename = "scan_report_" + datetime.now().strftime(
        "%Y%m%d_%H%M%S_%f"
    ) + ".json"

    report_path = os.path.join(reports_folder, filename)

    with open(report_path, "w", encoding="utf-8") as file:
        json.dump(report_data, file, indent=4, default=str)

    return report_path


def generate_txt_report(
    target,
    results,
    summary,
    scan_time,
    total_scanned=None,
    scan_duration=None,
    report_id=None
):
    """Generate a readable professional TXT security report."""

    findings = normalize_findings(results)

    reports_folder = get_project_reports_folder()

    filename = "scan_report_" + datetime.now().strftime(
        "%Y%m%d_%H%M%S_%f"
    ) + ".txt"

    report_path = os.path.join(reports_folder, filename)

    with open(report_path, "w", encoding="utf-8") as file:

        file.write("=" * 70 + "\n")
        file.write("PYTHON NETWORK SECURITY SCANNER\n")
        file.write("NETWORK SECURITY SCAN REPORT\n")
        file.write("REPORT VERSION 5.0\n")
        file.write("=" * 70 + "\n\n")

        file.write(f"Report ID: {report_id}\n")
        file.write(f"Target IP: {target}\n")
        file.write(f"Scan Date: {scan_time}\n")
        file.write("Scan Type: Concurrent TCP Port Scan with Service Probes\n")

        file.write(
            f"Total Ports Scanned: {total_scanned if total_scanned is not None else 'Not provided'}\n"
        )

        file.write(f"Total Open Ports: {len(findings)}\n")

        if scan_duration is not None:
            file.write(f"Scan Duration: {scan_duration:.2f} seconds\n")

        file.write("\n")

        file.write("=" * 70 + "\n")
        file.write("SECURITY RISK SUMMARY\n")
        file.write("=" * 70 + "\n")

        file.write(f"High Risks: {summary['high']}\n")
        file.write(f"Medium Risks: {summary['medium']}\n")
        file.write(f"Low Risks: {summary['low']}\n")
        file.write(f"Unknown Risks: {summary['unknown']}\n")

        file.write("\n")

        file.write("=" * 70 + "\n")
        file.write("DETAILED SECURITY FINDINGS\n")
        file.write("=" * 70 + "\n")

        if findings:

            for index, item in enumerate(findings, start=1):

                file.write(f"\nFinding #{index}\n")
                file.write("-" * 70 + "\n")

                fields = [
                    ("Port", item.get("port", "N/A")),
                    ("Service", item.get("service", "Unknown")),
                    ("Status", item.get("status", "Unknown")),
                    ("Risk Level", item.get("risk", "UNKNOWN")),
                    ("Detection Confidence", item.get("detection_confidence")),
                    ("Detection Method", item.get("detection_method")),
                    ("Service Detected", item.get("service_detected")),
                    ("Service Banner", item.get("banner")),
                    ("Assessment Basis", item.get("assessment_basis")),
                    ("Risk Assessment Basis", item.get("risk_assessment_basis")),
                    ("Description", item.get("description")),
                    ("Recommendation", item.get("recommendation"))
                ]

                for label, value in fields:
                    if value is None or value == "":
                        value = "Not available"

                    file.write(f"{label}: {value}\n")

                file.write("\nEvidence:\n")

                evidence = item.get("evidence")

                if isinstance(evidence, (dict, list)):
                    evidence = json.dumps(evidence, indent=4)

                file.write(
                    str(evidence) if evidence else "Not available"
                )

                file.write("\n")

        else:
            file.write("\nNo open ports were detected during this scan.\n")

        file.write("\n")

        file.write("=" * 70 + "\n")
        file.write("SCANNING METHODOLOGY\n")
        file.write("=" * 70 + "\n")

        for index, step in enumerate(get_methodology(), start=1):
            file.write(f"{index}. {step}\n")

        file.write("\n")

        file.write("=" * 70 + "\n")
        file.write("LIMITATIONS AND IMPORTANT NOTES\n")
        file.write("=" * 70 + "\n")

        for limitation in get_limitations():
            file.write("- " + limitation + "\n")

        file.write("\n")
        file.write("=" * 70 + "\n")
        file.write("END OF REPORT\n")
        file.write("=" * 70 + "\n")

    return report_path


def pdf_paragraph(value):
    """Convert values into safe ReportLab paragraph text."""

    if value is None or value == "":
        value = "Not available"

    if isinstance(value, (dict, list)):
        value = json.dumps(value, indent=2, default=str)

    value = str(value)

    # Keep unsupported characters from breaking PDF generation.
    value = value.encode("latin-1", errors="replace").decode("latin-1")

    return escape(value).replace("\n", "<br/>")


def generate_pdf_report(
    target,
    results,
    summary,
    scan_time,
    total_scanned=None,
    scan_duration=None,
    report_id=None
):
    """Generate a professional PDF security report."""

    findings = normalize_findings(results)

    reports_folder = get_project_reports_folder()

    filename = "scan_report_" + datetime.now().strftime(
        "%Y%m%d_%H%M%S_%f"
    ) + ".pdf"

    report_path = os.path.join(reports_folder, filename)

    styles = getSampleStyleSheet()

    title_style = ParagraphStyle(
        "ReportTitle",
        parent=styles["Title"],
        fontSize=19,
        leading=24,
        alignment=TA_CENTER,
        textColor=colors.HexColor("#17365D"),
        spaceAfter=8
    )

    subtitle_style = ParagraphStyle(
        "ReportSubtitle",
        parent=styles["Normal"],
        fontSize=11,
        leading=15,
        alignment=TA_CENTER,
        textColor=colors.HexColor("#555555"),
        spaceAfter=16
    )

    heading_style = ParagraphStyle(
        "ReportHeading",
        parent=styles["Heading2"],
        fontSize=13,
        leading=17,
        textColor=colors.HexColor("#17365D"),
        spaceBefore=12,
        spaceAfter=7
    )

    finding_style = ParagraphStyle(
        "FindingHeading",
        parent=styles["Heading3"],
        fontSize=11,
        leading=14,
        textColor=colors.HexColor("#17365D"),
        spaceBefore=10,
        spaceAfter=5
    )

    body_style = ParagraphStyle(
        "ReportBody",
        parent=styles["BodyText"],
        fontSize=8.5,
        leading=12,
        spaceAfter=3,
        wordWrap="CJK"
    )

    small_style = ParagraphStyle(
        "ReportSmall",
        parent=body_style,
        fontSize=7.5,
        leading=10
    )

    doc = SimpleDocTemplate(
        report_path,
        pagesize=A4,
        rightMargin=17 * mm,
        leftMargin=17 * mm,
        topMargin=18 * mm,
        bottomMargin=18 * mm,
        title="Network Security Scan Report",
        author=PROJECT_NAME
    )

    story = []

    story.append(Paragraph(
        "PYTHON NETWORK SECURITY SCANNER",
        title_style
    ))

    story.append(Paragraph(
        "NETWORK SECURITY SCAN REPORT - VERSION 5.0",
        subtitle_style
    ))

    story.append(Paragraph("Scan Information", heading_style))

    information = [
        ["Report ID", pdf_paragraph(report_id)],
        ["Target IP", pdf_paragraph(target)],
        ["Scan Date", pdf_paragraph(scan_time)],
        ["Scan Type", "Concurrent TCP scan with limited service probes"],
        [
            "Total Ports Scanned",
            pdf_paragraph(
                total_scanned if total_scanned is not None else "Not provided"
            )
        ],
        ["Total Open Ports", str(len(findings))],
        [
            "Scan Duration",
            pdf_paragraph(
                f"{scan_duration:.2f} seconds"
                if scan_duration is not None
                else "Not provided"
            )
        ]
    ]

    info_table = Table(
        [
            [
                Paragraph("<b>" + label + "</b>", body_style),
                Paragraph(value, body_style)
            ]
            for label, value in information
        ],
        colWidths=[48 * mm, 115 * mm]
    )

    info_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#EAF0F6")),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#C8D2DC")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 7),
        ("RIGHTPADDING", (0, 0), (-1, -1), 7),
        ("TOPPADDING", (0, 0), (-1, -1), 6),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 6)
    ]))

    story.append(info_table)

    story.append(Paragraph("Security Risk Summary", heading_style))

    risk_data = [
        ["Risk Category", "Number of Findings"],
        ["High", str(summary["high"])],
        ["Medium", str(summary["medium"])],
        ["Low", str(summary["low"])],
        ["Unknown", str(summary["unknown"])]
    ]

    risk_table = Table(
        risk_data,
        colWidths=[75 * mm, 75 * mm]
    )

    risk_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#17365D")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#C8D2DC")),
        ("ALIGN", (1, 1), (1, -1), "CENTER"),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [
            colors.white,
            colors.HexColor("#F3F6F9")
        ]),
        ("TOPPADDING", (0, 0), (-1, -1), 6),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 6)
    ]))

    story.append(risk_table)

    story.append(Paragraph("Detailed Security Findings", heading_style))

    if findings:

        for index, item in enumerate(findings, start=1):

            story.append(Paragraph(
                f"Finding #{index} - Port {pdf_paragraph(item.get('port', 'N/A'))}",
                finding_style
            ))

            fields = [
                ("Service", item.get("service", "Unknown")),
                ("Status", item.get("status", "Unknown")),
                ("Risk Level", item.get("risk", "UNKNOWN")),
                ("Detection Confidence", item.get("detection_confidence")),
                ("Detection Method", item.get("detection_method")),
                ("Service Detected", item.get("service_detected")),
                ("Service Banner", item.get("banner")),
                ("Assessment Basis", item.get("assessment_basis")),
                ("Risk Assessment Basis", item.get("risk_assessment_basis")),
                ("Description", item.get("description")),
                ("Recommendation", item.get("recommendation")),
                ("Evidence", item.get("evidence"))
            ]

            finding_data = []

            for label, value in fields:

                finding_data.append([
                    Paragraph(
                        "<b>" + escape(label) + "</b>",
                        small_style
                    ),
                    Paragraph(
                        pdf_paragraph(value),
                        small_style
                    )
                ])

            finding_table = Table(
                finding_data,
                colWidths=[48 * mm, 115 * mm],
                splitByRow=1
            )

            finding_table.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#EAF0F6")),
                ("GRID", (0, 0), (-1, -1), 0.35, colors.HexColor("#C8D2DC")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LEFTPADDING", (0, 0), (-1, -1), 6),
                ("RIGHTPADDING", (0, 0), (-1, -1), 6),
                ("TOPPADDING", (0, 0), (-1, -1), 5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 5)
            ]))

            story.append(finding_table)
            story.append(Spacer(1, 7))

    else:
        story.append(Paragraph(
            "No open ports were detected during this scan.",
            body_style
        ))

    story.append(Paragraph("Scanning Methodology", heading_style))

    for index, step in enumerate(get_methodology(), start=1):
        story.append(Paragraph(
            f"{index}. {pdf_paragraph(step)}",
            body_style
        ))

    story.append(Paragraph(
        "Limitations and Important Notes",
        heading_style
    ))

    for limitation in get_limitations():
        story.append(Paragraph(
            "- " + pdf_paragraph(limitation),
            body_style
        ))

    story.append(Spacer(1, 15))

    story.append(Paragraph(
        "END OF REPORT",
        subtitle_style
    ))

    def add_page_number(canvas, document):
        canvas.saveState()

        canvas.setFont("Helvetica", 8)
        canvas.setFillColor(colors.HexColor("#666666"))

        canvas.drawString(
            17 * mm,
            10 * mm,
            "Python Network Security Scanner - Confidentiality depends on handling"
        )

        canvas.drawRightString(
            A4[0] - 17 * mm,
            10 * mm,
            f"Page {document.page}"
        )

        canvas.restoreState()

    doc.build(
        story,
        onFirstPage=add_page_number,
        onLaterPages=add_page_number
    )

    return report_path


def generate_reports(
    target,
    results,
    total_scanned=None,
    scan_duration=None
):
    """
    Generate JSON, TXT and PDF security reports.

    Existing GUI return values are preserved:
    (json_path, txt_path)
    """

    scan_time = datetime.now().astimezone().isoformat(
        timespec="seconds"
    )

    report_id = "NSR-" + datetime.now().strftime(
        "%Y%m%d-%H%M%S-%f"
    )

    summary = calculate_summary(results)

    json_path = generate_json_report(
        target,
        results,
        summary,
        scan_time,
        total_scanned,
        scan_duration,
        report_id
    )

    txt_path = generate_txt_report(
        target,
        results,
        summary,
        scan_time,
        total_scanned,
        scan_duration,
        report_id
    )

    pdf_path = generate_pdf_report(
        target,
        results,
        summary,
        scan_time,
        total_scanned,
        scan_duration,
        report_id
    )

    print("\nREPORTS GENERATED SUCCESSFULLY!")
    print("=" * 50)

    print("Report ID:", report_id)
    print("Target:", target)
    print("Open ports:", len(results))
    print("JSON Report:", json_path)
    print("TXT Report:", txt_path)
    print("PDF Report:", pdf_path)

    # Preserve compatibility with the existing GUI.
    return json_path, txt_path


# ==========================================================
# END OF ADVANCED REPORT GENERATOR
# VERSION 5.0
# ==========================================================
