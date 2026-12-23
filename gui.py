import tkinter as tk
from tkinter import ttk, messagebox
import threading
import time
import json
from datetime import datetime

from scanner.port_scanner import scan_ports
from scanner.security_analyzer import analyze_open_ports
from scanner.report_generator import (
    generate_reports,
    generate_pdf_report,
    calculate_summary
)

from database.scanner_database import (
    save_scan,
    get_scan_history,
    get_scan_details,
    compare_scans,
    get_scan_analytics
)

# ==========================================
# SCANNER CONFIGURATION
# ==========================================

security_results = []
scan_completed = False

total_ports_scanned = 0
scan_duration_seconds = 0.0
current_scan_id = None

ALLOWED_TARGET = "127.0.0.1"

MAX_PORT_RANGE = 1000
MIN_TIMEOUT = 0.2
MAX_TIMEOUT = 5.0

# ==========================================
# COLORS
# ==========================================

BG_COLOR = "#172033"
PANEL_COLOR = "#222F45"
TEXT_COLOR = "#FFFFFF"
ACCENT_COLOR = "#3498DB"
HIGH_COLOR = "#E74C3C"
MEDIUM_COLOR = "#F39C12"
LOW_COLOR = "#27AE60"
UNKNOWN_COLOR = "#95A5A6"

# ==========================================
# DETECTION EVIDENCE HELPERS
# ==========================================

def get_finding_evidence(item):
    """Retrieve detection evidence from a finding."""

    evidence = item.get("evidence", {})

    if isinstance(evidence, str):
        try:
            evidence = json.loads(evidence)
        except (json.JSONDecodeError, TypeError):
            evidence = {}

    if not isinstance(evidence, dict):
        evidence = {}

    combined = dict(evidence)

    for key, value in item.items():
        if key != "evidence" and value is not None:
            combined[key] = value

    return combined


def get_detection_confidence(item):
    """Return detection confidence with compatibility for old records."""

    evidence = get_finding_evidence(item)

    return evidence.get(
        "detection_confidence",
        "NOT RECORDED"
    )


# ==========================================
# MAIN WINDOW
# ==========================================

root = tk.Tk()
root.title("Python Network Security Scanner")
root.geometry("1100x780")
root.minsize(950, 650)
root.configure(bg=BG_COLOR)

# ==========================================
# STYLE CONFIGURATION
# ==========================================

style = ttk.Style()
style.theme_use("clam")

style.configure(
    "Treeview",
    background="#26364F",
    foreground="white",
    fieldbackground="#26364F",
    rowheight=32,
    font=("Arial", 10)
)

style.configure(
    "Treeview.Heading",
    background="#3498DB",
    foreground="white",
    font=("Arial", 10, "bold")
)

style.map(
    "Treeview",
    background=[("selected", "#3498DB")],
    foreground=[("selected", "white")]
)

style.configure(
    "TProgressbar",
    troughcolor="#26364F",
    background="#3498DB",
    thickness=15
)

# ==========================================
# SCAN FUNCTIONS
# ==========================================

def start_scan():
    """Validate input and start a localhost scan."""

    global scan_completed
    global security_results
    global total_ports_scanned
    global scan_duration_seconds
    global current_scan_id

    target = target_entry.get().strip()

    if target != ALLOWED_TARGET:
        messagebox.showwarning(
            "Invalid Target",
            "For this project stage, use 127.0.0.1 only."
        )
        return

    try:
        start_port = int(start_port_entry.get())
        end_port = int(end_port_entry.get())
        timeout = float(timeout_entry.get())

        if not 1 <= start_port <= 65535:
            raise ValueError(
                "Start port must be between 1 and 65535."
            )

        if not 1 <= end_port <= 65535:
            raise ValueError(
                "End port must be between 1 and 65535."
            )

        if start_port > end_port:
            raise ValueError(
                "Start port cannot be greater than end port."
            )

        total_ports = end_port - start_port + 1

        if total_ports > MAX_PORT_RANGE:
            raise ValueError(
                "You can scan a maximum of 1000 ports at once."
            )

        if not MIN_TIMEOUT <= timeout <= MAX_TIMEOUT:
            raise ValueError(
                "Timeout must be between 0.2 and 5 seconds."
            )

    except ValueError as error:
        messagebox.showerror("Invalid Input", str(error))
        return

    ports = list(range(start_port, end_port + 1))

    scan_completed = False
    security_results = []
    total_ports_scanned = 0
    scan_duration_seconds = 0.0
    current_scan_id = None

    scan_button.config(state="disabled")
    report_button.config(state="disabled")
    pdf_button.config(state="disabled")

    results_table.delete(*results_table.get_children())

    summary_label.config(text="Waiting for scan results...")

    status_label.config(
        text=f"Scanning {total_ports} ports on localhost...",
        fg=ACCENT_COLOR
    )

    progress_bar.start(10)

    threading.Thread(
        target=perform_scan,
        args=(target, ports, timeout),
        daemon=True
    ).start()


def perform_scan(target, ports, timeout):
    """Run the scan in a background thread."""

    start_time = time.perf_counter()

    try:
        open_ports = scan_ports(target, ports, timeout)

        results = analyze_open_ports(open_ports)

        duration = time.perf_counter() - start_time

        root.after(
            0,
            display_results,
            results,
            len(ports),
            duration
        )

    except Exception as error:
        root.after(0, show_scan_error, str(error))


def display_results(results, total_scanned, duration):
    """Display results and save scan history."""

    global security_results
    global scan_completed
    global total_ports_scanned
    global scan_duration_seconds
    global current_scan_id

    security_results = results
    total_ports_scanned = total_scanned
    scan_duration_seconds = duration

    progress_bar.stop()

    for item in results:

        risk = item.get("risk", "UNKNOWN")
        confidence = get_detection_confidence(item)

        results_table.insert(
            "",
            tk.END,
            values=(
                item["port"],
                item["service"],
                item["status"],
                risk,
                confidence
            ),
            tags=(risk,)
        )

    high = sum(1 for item in results if item.get("risk") == "HIGH")
    medium = sum(1 for item in results if item.get("risk") == "MEDIUM")
    low = sum(1 for item in results if item.get("risk") == "LOW")
    unknown = sum(1 for item in results if item.get("risk") == "UNKNOWN")

    summary_label.config(
        text=(
            f"PORTS CHECKED: {total_scanned}     "
            f"OPEN PORTS: {len(results)}     "
            f"HIGH: {high}     "
            f"MEDIUM: {medium}     "
            f"LOW: {low}     "
            f"UNKNOWN: {unknown}\n"
            f"SCAN DURATION: {duration:.2f} seconds"
        )
    )

    try:
        current_scan_id = save_scan(
            target=ALLOWED_TARGET,
            results=results,
            total_ports_scanned=total_scanned,
            scan_duration=duration
        )

        scan_completed = True

        status_label.config(
            text="Scan completed successfully! Results saved to SQLite.",
            fg=LOW_COLOR
        )

        summary_label.config(
            text=summary_label.cget("text")
            + f"\nDATABASE: SAVED | SCAN ID: {current_scan_id}"
        )

        report_button.config(state="normal")
        pdf_button.config(state="normal")

    except Exception as error:
        current_scan_id = None
        scan_completed = False

        status_label.config(
            text="Scan completed, but database storage failed.",
            fg=HIGH_COLOR
        )

        summary_label.config(
            text=summary_label.cget("text")
            + f"\nDATABASE SAVE FAILED: {error}"
        )

        report_button.config(state="disabled")
        pdf_button.config(state="disabled")

    scan_button.config(state="normal")


def show_scan_error(error_message):
    """Display scan errors and restore the interface."""

    global scan_completed
    global security_results
    global total_ports_scanned
    global scan_duration_seconds

    progress_bar.stop()

    scan_completed = False
    security_results = []
    total_ports_scanned = 0
    scan_duration_seconds = 0.0

    status_label.config(text="Scan failed.", fg=HIGH_COLOR)

    scan_button.config(state="normal")
    report_button.config(state="disabled")
    pdf_button.config(state="disabled")

    messagebox.showerror("Scanner Error", error_message)


# ==========================================
# PORT DETAILS WINDOW
# ==========================================

def show_port_details(event=None):
    """Show detailed security and detection evidence."""

    selected = results_table.selection()

    if not selected:
        return

    selected_values = results_table.item(
        selected[0],
        "values"
    )

    selected_port = int(selected_values[0])

    for item in security_results:

        if item["port"] != selected_port:
            continue

        evidence = get_finding_evidence(item)

        details = tk.Toplevel(root)
        details.title("Security Finding Details")
        details.geometry("680x650")
        details.minsize(550, 500)
        details.configure(bg=BG_COLOR)

        tk.Label(
            details,
            text=f"PORT {selected_port} - {item['service']}",
            font=("Arial", 16, "bold"),
            bg=BG_COLOR,
            fg=TEXT_COLOR
        ).pack(pady=15)

        risk = item.get("risk", "UNKNOWN")

        risk_color = {
            "HIGH": HIGH_COLOR,
            "MEDIUM": MEDIUM_COLOR,
            "LOW": LOW_COLOR,
            "UNKNOWN": UNKNOWN_COLOR
        }.get(risk, UNKNOWN_COLOR)

        tk.Label(
            details,
            text=f"Risk Level: {risk}",
            font=("Arial", 12, "bold"),
            bg=BG_COLOR,
            fg=risk_color
        ).pack(pady=4)

        confidence = evidence.get(
            "detection_confidence",
            "NOT RECORDED"
        )

        tk.Label(
            details,
            text=f"Detection Confidence: {confidence}",
            font=("Arial", 11, "bold"),
            bg=BG_COLOR,
            fg=ACCENT_COLOR
        ).pack(pady=4)

        information = [
            ("Detection Method", "detection_method"),
            ("Service Detected", "service_detected"),
            ("Service Banner", "banner"),
            ("Assessment Basis", "assessment_basis"),
            ("Risk Assessment Basis", "risk_assessment_basis"),
            ("Description", "description"),
            ("Recommendation", "recommendation"),
            ("Evidence", "evidence")
        ]

        text_frame = tk.Frame(details, bg=PANEL_COLOR)
        text_frame.pack(
            fill="both",
            expand=True,
            padx=20,
            pady=15
        )

        scrollbar = ttk.Scrollbar(text_frame)
        scrollbar.pack(side="right", fill="y")

        text_area = tk.Text(
            text_frame,
            wrap="word",
            font=("Arial", 10),
            bg="#26364F",
            fg=TEXT_COLOR,
            relief="flat",
            padx=12,
            pady=10,
            yscrollcommand=scrollbar.set
        )

        text_area.pack(
            side="left",
            fill="both",
            expand=True
        )

        scrollbar.config(command=text_area.yview)

        for heading, key in information:

            value = evidence.get(key)

            if value is None or value == "":
                value = "Not available"

            text_area.insert(
                tk.END,
                f"{heading}:\n",
                "heading"
            )

            text_area.insert(
                tk.END,
                f"{value}\n\n"
            )

        text_area.tag_configure(
            "heading",
            font=("Arial", 10, "bold"),
            foreground="#5DADE2"
        )

        text_area.config(state="disabled")

        break


# ==========================================
# SCAN HISTORY WINDOW
# ==========================================

def show_scan_history():
    """Display saved scans and their findings."""

    history_window = tk.Toplevel(root)
    history_window.title("Scan History")
    history_window.geometry("1150x700")
    history_window.minsize(950, 550)
    history_window.configure(bg=BG_COLOR)

    tk.Label(
        history_window,
        text="SCAN HISTORY",
        font=("Arial", 18, "bold"),
        bg=BG_COLOR,
        fg=TEXT_COLOR
    ).pack(pady=(15, 5))

    tk.Label(
        history_window,
        text="Select a saved scan to inspect its results and findings.",
        font=("Arial", 10),
        bg=BG_COLOR,
        fg="#AAB7C4"
    ).pack(pady=(0, 12))

    history_frame = tk.Frame(
        history_window,
        bg=PANEL_COLOR,
        padx=8,
        pady=8
    )
    history_frame.pack(fill="both", expand=True, padx=15, pady=5)

    history_columns = (
        "Scan ID",
        "Date",
        "Target",
        "Ports Scanned",
        "Open Ports",
        "Duration"
    )

    history_table = ttk.Treeview(
        history_frame,
        columns=history_columns,
        show="headings",
        height=9
    )

    widths = {
        "Scan ID": 245,
        "Date": 190,
        "Target": 110,
        "Ports Scanned": 110,
        "Open Ports": 90,
        "Duration": 100
    }

    for column in history_columns:
        history_table.heading(column, text=column.upper())
        history_table.column(
            column,
            width=widths[column],
            anchor="center"
        )

    history_scrollbar = ttk.Scrollbar(
        history_frame,
        orient="vertical",
        command=history_table.yview
    )

    history_table.configure(
        yscrollcommand=history_scrollbar.set
    )

    history_table.pack(side="left", fill="both", expand=True)
    history_scrollbar.pack(side="right", fill="y")

    tk.Label(
        history_window,
        text="SELECTED SCAN DETAILS",
        font=("Arial", 12, "bold"),
        bg=BG_COLOR,
        fg=TEXT_COLOR
    ).pack(anchor="w", padx=20, pady=(12, 5))

    details_text = tk.Text(
        history_window,
        height=6,
        font=("Consolas", 9),
        bg="#26364F",
        fg=TEXT_COLOR,
        relief="flat",
        wrap="word"
    )
    details_text.pack(fill="x", padx=20, pady=5)

    details_text.insert(
        tk.END,
        "Select a scan from the table above."
    )
    details_text.config(state="disabled")

    tk.Label(
        history_window,
        text="SAVED SECURITY FINDINGS",
        font=("Arial", 12, "bold"),
        bg=BG_COLOR,
        fg=TEXT_COLOR
    ).pack(anchor="w", padx=20, pady=(10, 5))

    findings_frame = tk.Frame(
        history_window,
        bg=PANEL_COLOR
    )
    findings_frame.pack(
        fill="both",
        expand=True,
        padx=20,
        pady=(0, 10)
    )

    finding_columns = (
        "Port",
        "Service",
        "Status",
        "Risk",
        "Detection Confidence",
        "Recommendation"
    )

    findings_table = ttk.Treeview(
        findings_frame,
        columns=finding_columns,
        show="headings",
        height=5
    )

    finding_widths = {
        "Port": 60,
        "Service": 90,
        "Status": 85,
        "Risk": 75,
        "Detection Confidence": 150,
        "Recommendation": 480
    }

    for column in finding_columns:
        findings_table.heading(column, text=column.upper())
        findings_table.column(
            column,
            width=finding_widths[column],
            anchor="center"
        )

    for risk, background, foreground in (
        ("HIGH", "#FCE4E4", "#C0392B"),
        ("MEDIUM", "#FFF0D5", "#A65E00"),
        ("LOW", "#DDF5E5", "#196F3D"),
        ("UNKNOWN", "#E5E7E9", "#34495E")
    ):
        findings_table.tag_configure(
            risk,
            background=background,
            foreground=foreground
        )

    findings_scrollbar = ttk.Scrollbar(
        findings_frame,
        orient="vertical",
        command=findings_table.yview
    )

    findings_table.configure(
        yscrollcommand=findings_scrollbar.set
    )

    findings_table.pack(side="left", fill="both", expand=True)
    findings_scrollbar.pack(side="right", fill="y")

    def refresh_history():
        """Reload saved scan records."""

        history_table.delete(*history_table.get_children())
        findings_table.delete(*findings_table.get_children())

        details_text.config(state="normal")
        details_text.delete("1.0", tk.END)
        details_text.insert(
            tk.END,
            "Select a scan from the table above."
        )
        details_text.config(state="disabled")

        try:
            scans = get_scan_history(limit=100)

            for scan in scans:
                history_table.insert(
                    "",
                    tk.END,
                    iid=scan["scan_id"],
                    values=(
                        scan["scan_id"],
                        scan["scanned_at"],
                        scan["target"],
                        scan["total_ports_scanned"],
                        scan["total_open_ports"],
                        f'{scan["scan_duration_seconds"]:.2f} sec'
                    )
                )

            status_label_history.config(
                text=f"{len(scans)} saved scan(s) loaded.",
                fg=LOW_COLOR
            )

        except Exception as error:
            status_label_history.config(
                text=f"Database error: {error}",
                fg=HIGH_COLOR
            )

    def display_selected_scan(event=None):
        """Display metadata and findings for a selected scan."""

        selected = history_table.selection()

        if not selected:
            return

        scan_id = selected[0]

        try:
            data = get_scan_details(scan_id)

            if not data:
                messagebox.showwarning(
                    "Scan Not Found",
                    "The selected scan could not be found."
                )
                return

            scan = data["scan"]
            findings = data["findings"]

            details_text.config(state="normal")
            details_text.delete("1.0", tk.END)

            details_text.insert(
                tk.END,
                f'SCAN ID: {scan["scan_id"]}\n'
                f'TARGET: {scan["target"]}\n'
                f'DATE: {scan["scanned_at"]}\n'
                f'PORTS SCANNED: {scan["total_ports_scanned"]}\n'
                f'OPEN PORTS: {scan["total_open_ports"]}\n'
                f'DURATION: {scan["scan_duration_seconds"]:.2f} seconds\n\n'
                f'HIGH: {scan["high_count"]}   '
                f'MEDIUM: {scan["medium_count"]}   '
                f'LOW: {scan["low_count"]}   '
                f'UNKNOWN: {scan["unknown_count"]}'
            )

            details_text.config(state="disabled")

            findings_table.delete(
                *findings_table.get_children()
            )

            for finding in findings:

                risk = finding["risk_level"]

                evidence = get_finding_evidence(finding)

                confidence = evidence.get(
                    "detection_confidence",
                    "NOT RECORDED"
                )

                findings_table.insert(
                    "",
                    tk.END,
                    values=(
                        finding["port"],
                        finding["service"],
                        finding["status"],
                        risk,
                        confidence,
                        finding["recommendation"]
                    ),
                    tags=(risk,)
                )

            if not findings:
                status_label_history.config(
                    text="Selected scan has no recorded open-port findings.",
                    fg=UNKNOWN_COLOR
                )
            else:
                status_label_history.config(
                    text=f"{len(findings)} finding(s) loaded.",
                    fg=LOW_COLOR
                )

        except Exception as error:
            messagebox.showerror(
                "History Error",
                str(error)
            )

    history_table.bind(
        "<<TreeviewSelect>>",
        display_selected_scan
    )

    bottom_frame = tk.Frame(
        history_window,
        bg=BG_COLOR
    )
    bottom_frame.pack(fill="x", padx=20, pady=(0, 15))

    status_label_history = tk.Label(
        bottom_frame,
        text="Loading scan history...",
        font=("Arial", 9),
        bg=BG_COLOR,
        fg=TEXT_COLOR
    )
    status_label_history.pack(side="left")

    tk.Button(
        bottom_frame,
        text="REFRESH HISTORY",
        font=("Arial", 9, "bold"),
        bg=ACCENT_COLOR,
        fg="white",
        relief="flat",
        cursor="hand2",
        command=refresh_history,
        padx=15,
        pady=7
    ).pack(side="right")

    refresh_history()




# ==========================================
# SCAN COMPARISON WINDOW
# ==========================================

def show_scan_comparison():
    """Compare two saved scans of the same target."""

    window = tk.Toplevel(root)
    window.title("Scan Comparison")
    window.geometry("1000x650")
    window.minsize(800, 500)
    window.configure(bg=BG_COLOR)

    tk.Label(
        window,
        text="SCAN COMPARISON",
        font=("Arial", 18, "bold"),
        bg=BG_COLOR,
        fg=TEXT_COLOR
    ).pack(pady=(15, 5))

    tk.Label(
        window,
        text="Compare two saved scans of the same localhost target.",
        font=("Arial", 10),
        bg=BG_COLOR,
        fg="#AAB7C4"
    ).pack(pady=(0, 12))

    selection_frame = tk.Frame(
        window,
        bg=PANEL_COLOR,
        padx=15,
        pady=15
    )
    selection_frame.pack(fill="x", padx=20, pady=8)

    scans = []

    try:
        scans = get_scan_history(limit=100)
    except Exception as error:
        messagebox.showerror(
            "Database Error",
            str(error),
            parent=window
        )

    scan_options = [
        f'{scan["scan_id"]} | {scan["scanned_at"]}'
        for scan in scans
    ]

    option_to_id = {
        option: scan["scan_id"]
        for option, scan in zip(scan_options, scans)
    }

    tk.Label(
        selection_frame,
        text="OLDER SCAN:",
        bg=PANEL_COLOR,
        fg=TEXT_COLOR,
        font=("Arial", 9, "bold")
    ).grid(row=0, column=0, padx=5, pady=8, sticky="w")

    older_combo = ttk.Combobox(
        selection_frame,
        values=scan_options,
        state="readonly",
        width=48
    )
    older_combo.grid(row=0, column=1, padx=5, pady=8)

    tk.Label(
        selection_frame,
        text="NEWER SCAN:",
        bg=PANEL_COLOR,
        fg=TEXT_COLOR,
        font=("Arial", 9, "bold")
    ).grid(row=1, column=0, padx=5, pady=8, sticky="w")

    newer_combo = ttk.Combobox(
        selection_frame,
        values=scan_options,
        state="readonly",
        width=48
    )
    newer_combo.grid(row=1, column=1, padx=5, pady=8)

    if len(scan_options) >= 2:
        older_combo.current(1)
        newer_combo.current(0)

    result_label = tk.Label(
        window,
        text="Select two scans and click COMPARE.",
        bg=BG_COLOR,
        fg=TEXT_COLOR,
        font=("Arial", 10, "bold")
    )
    result_label.pack(pady=8)

    result_frame = tk.Frame(window, bg=PANEL_COLOR)
    result_frame.pack(
        fill="both",
        expand=True,
        padx=20,
        pady=8
    )

    columns = ("Category", "Port", "Service", "Details")

    comparison_table = ttk.Treeview(
        result_frame,
        columns=columns,
        show="headings"
    )

    widths = {
        "Category": 190,
        "Port": 80,
        "Service": 130,
        "Details": 450
    }

    for column in columns:
        comparison_table.heading(column, text=column.upper())
        comparison_table.column(
            column,
            width=widths[column],
            anchor="center"
        )

    comparison_scroll = ttk.Scrollbar(
        result_frame,
        orient="vertical",
        command=comparison_table.yview
    )

    comparison_table.configure(
        yscrollcommand=comparison_scroll.set
    )

    comparison_table.pack(side="left", fill="both", expand=True)
    comparison_scroll.pack(side="right", fill="y")

    def run_comparison():
        comparison_table.delete(
            *comparison_table.get_children()
        )

        older_option = older_combo.get()
        newer_option = newer_combo.get()

        if older_option not in option_to_id or newer_option not in option_to_id:
            messagebox.showwarning(
                "Select Scans",
                "Please select both scans.",
                parent=window
            )
            return

        older_id = option_to_id[older_option]
        newer_id = option_to_id[newer_option]

        try:
            comparison = compare_scans(
                older_id,
                newer_id
            )

            summary = comparison["summary"]

            result_label.config(
                text=(
                    f'OLDER OPEN PORTS: {summary["older_open_ports"]}    '
                    f'NEWER OPEN PORTS: {summary["newer_open_ports"]}    '
                    f'NEW: {summary["newly_detected_count"]}    '
                    f'NO LONGER DETECTED: {summary["no_longer_detected_count"]}    '
                    f'RISK CHANGES: {summary["risk_changes_count"]}'
                ),
                fg=ACCENT_COLOR
            )

            for item in comparison["newly_detected_ports"]:
                comparison_table.insert(
                    "",
                    tk.END,
                    values=(
                        "NEWLY DETECTED",
                        item["port"],
                        item["service"],
                        f'Risk: {item["risk_level"]}'
                    )
                )

            for item in comparison["no_longer_detected_ports"]:
                comparison_table.insert(
                    "",
                    tk.END,
                    values=(
                        "NO LONGER DETECTED",
                        item["port"],
                        item["service"],
                        f'Previous risk: {item["risk_level"]}'
                    )
                )

            for item in comparison["unchanged_ports"]:
                comparison_table.insert(
                    "",
                    tk.END,
                    values=(
                        "UNCHANGED",
                        item["port"],
                        item["service"],
                        f'Current risk: {item["risk"]}'
                    )
                )

            for item in comparison["risk_changes"]:
                comparison_table.insert(
                    "",
                    tk.END,
                    values=(
                        "RISK LEVEL CHANGED",
                        item["port"],
                        item["service"],
                        f'{item["old_risk"]} -> {item["new_risk"]}'
                    )
                )

            if not comparison_table.get_children():
                result_label.config(
                    text="No open-port findings were recorded in either scan.",
                    fg=UNKNOWN_COLOR
                )

        except Exception as error:
            messagebox.showerror(
                "Comparison Error",
                str(error),
                parent=window
            )

    tk.Button(
        selection_frame,
        text="COMPARE SCANS",
        font=("Arial", 10, "bold"),
        bg=ACCENT_COLOR,
        fg="white",
        relief="flat",
        cursor="hand2",
        command=run_comparison,
        padx=18,
        pady=8
    ).grid(row=0, column=2, rowspan=2, padx=15)

    tk.Label(
        window,
        text="Note: No longer detected does not necessarily mean confirmed closed.",
        font=("Arial", 9),
        bg=BG_COLOR,
        fg="#AAB7C4"
    ).pack(pady=(3, 12))


# ==========================================
# ANALYTICS DASHBOARD
# ==========================================

def show_analytics_dashboard():
    """Display historical scan statistics."""

    window = tk.Toplevel(root)
    window.title("Historical Analytics Dashboard")
    window.geometry("850x650")
    window.minsize(700, 500)
    window.configure(bg=BG_COLOR)

    tk.Label(
        window,
        text="HISTORICAL ANALYTICS DASHBOARD",
        font=("Arial", 18, "bold"),
        bg=BG_COLOR,
        fg=TEXT_COLOR
    ).pack(pady=(18, 5))

    tk.Label(
        window,
        text="Statistics calculated from the latest 100 saved scans.",
        font=("Arial", 10),
        bg=BG_COLOR,
        fg="#AAB7C4"
    ).pack(pady=(0, 15))

    metrics_frame = tk.Frame(window, bg=BG_COLOR)
    metrics_frame.pack(fill="x", padx=20, pady=8)

    def create_metric(parent, title, value, color):
        card = tk.Frame(
            parent,
            bg=PANEL_COLOR,
            padx=12,
            pady=18
        )

        tk.Label(
            card,
            text=title,
            font=("Arial", 9, "bold"),
            bg=PANEL_COLOR,
            fg="#AAB7C4"
        ).pack()

        value_label = tk.Label(
            card,
            text=value,
            font=("Arial", 21, "bold"),
            bg=PANEL_COLOR,
            fg=color
        )
        value_label.pack(pady=8)

        return card, value_label

    metric_cards = []

    for title, color in (
        ("SCANS ANALYZED", ACCENT_COLOR),
        ("TOTAL OPEN FINDINGS", HIGH_COLOR),
        ("AVERAGE OPEN PORTS", MEDIUM_COLOR),
        ("AVERAGE DURATION", LOW_COLOR)
    ):
        card, value_label = create_metric(
            metrics_frame,
            title,
            "--",
            color
        )

        card.pack(
            side="left",
            fill="both",
            expand=True,
            padx=5
        )

        metric_cards.append(value_label)

    risk_frame = tk.Frame(
        window,
        bg=PANEL_COLOR,
        padx=20,
        pady=18
    )
    risk_frame.pack(fill="x", padx=25, pady=15)

    tk.Label(
        risk_frame,
        text="HISTORICAL RISK DISTRIBUTION",
        font=("Arial", 12, "bold"),
        bg=PANEL_COLOR,
        fg=TEXT_COLOR
    ).pack(anchor="w", pady=(0, 12))

    risk_labels = {}

    for risk, color in (
        ("HIGH", HIGH_COLOR),
        ("MEDIUM", MEDIUM_COLOR),
        ("LOW", LOW_COLOR),
        ("UNKNOWN", UNKNOWN_COLOR)
    ):
        label = tk.Label(
            risk_frame,
            text=f"{risk}: --",
            font=("Arial", 11, "bold"),
            bg=PANEL_COLOR,
            fg=color
        )
        label.pack(anchor="w", pady=4)
        risk_labels[risk] = label

    latest_frame = tk.Frame(
        window,
        bg=PANEL_COLOR,
        padx=20,
        pady=15
    )
    latest_frame.pack(fill="x", padx=25, pady=8)

    tk.Label(
        latest_frame,
        text="LATEST SAVED SCAN",
        font=("Arial", 11, "bold"),
        bg=PANEL_COLOR,
        fg=TEXT_COLOR
    ).pack(anchor="w", pady=(0, 8))

    latest_label = tk.Label(
        latest_frame,
        text="No scan data available.",
        font=("Arial", 10),
        bg=PANEL_COLOR,
        fg=TEXT_COLOR,
        justify="left",
        wraplength=750
    )
    latest_label.pack(anchor="w")

    status = tk.Label(
        window,
        text="",
        font=("Arial", 9),
        bg=BG_COLOR,
        fg=TEXT_COLOR
    )
    status.pack(pady=8)

    def refresh_analytics():
        try:
            analytics = get_scan_analytics(limit=100)

            metric_cards[0].config(
                text=str(analytics["scans_analyzed"])
            )

            metric_cards[1].config(
                text=str(analytics["total_open_ports_across_scans"])
            )

            metric_cards[2].config(
                text=f'{analytics["average_open_ports_per_scan"]:.2f}'
            )

            metric_cards[3].config(
                text=f'{analytics["average_scan_duration_seconds"]:.2f} sec'
            )

            for risk, label in risk_labels.items():
                label.config(
                    text=f'{risk}: {analytics["risk_totals"][risk]}'
                )

            latest = analytics["latest_scan"]

            if latest:
                latest_label.config(
                    text=(
                        f'SCAN ID: {latest["scan_id"]}\n'
                        f'DATE: {latest["scanned_at"]}\n'
                        f'TARGET: {latest["target"]}\n'
                        f'PORTS SCANNED: {latest["total_ports_scanned"]}\n'
                        f'OPEN PORTS: {latest["total_open_ports"]}'
                    )
                )
            else:
                latest_label.config(
                    text="No saved scans are available yet."
                )

            status.config(
                text="Analytics refreshed successfully.",
                fg=LOW_COLOR
            )

        except Exception as error:
            status.config(
                text=f"Analytics error: {error}",
                fg=HIGH_COLOR
            )

    tk.Button(
        window,
        text="REFRESH ANALYTICS",
        font=("Arial", 10, "bold"),
        bg=ACCENT_COLOR,
        fg="white",
        relief="flat",
        cursor="hand2",
        command=refresh_analytics,
        padx=20,
        pady=9
    ).pack(pady=10)

    refresh_analytics()


# ==========================================
# REPORT GENERATION
# ==========================================

def save_reports():
    """Generate JSON and TXT reports."""

    if not scan_completed:
        messagebox.showwarning(
            "No Scan Available",
            "Please complete a scan before generating reports."
        )
        return

    try:
        json_path, txt_path = generate_reports(
            target_entry.get().strip(),
            security_results,
            total_scanned=total_ports_scanned,
            scan_duration=scan_duration_seconds
        )

        messagebox.showinfo(
            "Reports Generated",
            "Your reports were saved successfully!\n\n"
            f"Ports Scanned: {total_ports_scanned}\n"
            f"Open Ports: {len(security_results)}\n"
            f"Scan Duration: {scan_duration_seconds:.2f} seconds\n\n"
            f"JSON Report:\n{json_path}\n\n"
            f"TXT Report:\n{txt_path}\n\n"
            "PDF Report:\nGenerated in the reports folder."
        )

    except Exception as error:
        messagebox.showerror("Report Error", str(error))


def export_pdf_only():
    """Generate a PDF report without creating JSON or TXT files."""

    if not scan_completed:
        messagebox.showwarning(
            "No Scan Available",
            "Please complete a scan before exporting a PDF."
        )
        return

    try:
        scan_time = datetime.now().astimezone().isoformat(
            timespec="seconds"
        )

        report_id = current_scan_id or (
            "NSR-PDF-" + datetime.now().strftime("%Y%m%d-%H%M%S-%f")
        )

        summary = calculate_summary(security_results)

        pdf_path = generate_pdf_report(
            target=ALLOWED_TARGET,
            results=security_results,
            summary=summary,
            scan_time=scan_time,
            total_scanned=total_ports_scanned,
            scan_duration=scan_duration_seconds,
            report_id=report_id
        )

        messagebox.showinfo(
            "PDF Export Successful",
            "Your PDF report was generated successfully!\n\n"
            f"Open Ports: {len(security_results)}\n"
            f"Scan Duration: {scan_duration_seconds:.2f} seconds\n\n"
            f"PDF Report:\n{pdf_path}"
        )

    except Exception as error:
        messagebox.showerror(
            "PDF Export Error",
            str(error)
        )


# ==========================================
# HEADER
# ==========================================

header_frame = tk.Frame(root, bg=BG_COLOR)
header_frame.pack(fill="x", pady=(20, 10))

tk.Label(
    header_frame,
    text="NETWORK SECURITY SCANNER",
    font=("Arial", 22, "bold"),
    bg=BG_COLOR,
    fg=TEXT_COLOR
).pack()

tk.Label(
    header_frame,
    text="TCP Port Detection and Security Risk Analysis",
    font=("Arial", 11),
    bg=BG_COLOR,
    fg="#AAB7C4"
).pack(pady=5)

# ==========================================
# INPUT PANEL
# ==========================================

input_frame = tk.Frame(
    root,
    bg=PANEL_COLOR,
    padx=15,
    pady=15
)
input_frame.pack(fill="x", padx=25, pady=12)

target_row = tk.Frame(input_frame, bg=PANEL_COLOR)
target_row.pack(fill="x", pady=5)

tk.Label(
    target_row,
    text="TARGET IP ADDRESS:",
    font=("Arial", 10, "bold"),
    bg=PANEL_COLOR,
    fg=TEXT_COLOR
).pack(side="left", padx=8)

target_entry = tk.Entry(
    target_row,
    font=("Arial", 11),
    width=20,
    justify="center",
    bg="white",
    fg=BG_COLOR
)
target_entry.insert(0, ALLOWED_TARGET)
target_entry.pack(side="left", padx=8, ipady=4)

options_row = tk.Frame(input_frame, bg=PANEL_COLOR)
options_row.pack(fill="x", pady=8)

tk.Label(
    options_row,
    text="START PORT:",
    bg=PANEL_COLOR,
    fg=TEXT_COLOR
).pack(side="left", padx=(5, 3))

start_port_entry = tk.Entry(
    options_row,
    width=8,
    justify="center"
)
start_port_entry.insert(0, "1")
start_port_entry.pack(side="left", padx=4, ipady=3)

tk.Label(
    options_row,
    text="END PORT:",
    bg=PANEL_COLOR,
    fg=TEXT_COLOR
).pack(side="left", padx=(10, 3))

end_port_entry = tk.Entry(
    options_row,
    width=8,
    justify="center"
)
end_port_entry.insert(0, "100")
end_port_entry.pack(side="left", padx=4, ipady=3)

tk.Label(
    options_row,
    text="TIMEOUT (SEC):",
    bg=PANEL_COLOR,
    fg=TEXT_COLOR
).pack(side="left", padx=(10, 3))

timeout_entry = tk.Entry(
    options_row,
    width=8,
    justify="center"
)
timeout_entry.insert(0, "1")
timeout_entry.pack(side="left", padx=4, ipady=3)

scan_button = tk.Button(
    options_row,
    text="START SCAN",
    font=("Arial", 10, "bold"),
    bg=ACCENT_COLOR,
    fg="white",
    activebackground="#2980B9",
    activeforeground="white",
    relief="flat",
    cursor="hand2",
    command=start_scan,
    padx=18,
    pady=7
)
scan_button.pack(side="left", padx=8)

history_button = tk.Button(
    options_row,
    text="SCAN HISTORY",
    font=("Arial", 10, "bold"),
    bg="#8E44AD",
    fg="white",
    activebackground="#71368A",
    activeforeground="white",
    relief="flat",
    cursor="hand2",
    command=show_scan_history,
    padx=15,
    pady=7
)
history_button.pack(side="left", padx=5)

comparison_button = tk.Button(
    options_row,
    text="COMPARE SCANS",
    font=("Arial", 10, "bold"),
    bg="#16A085",
    fg="white",
    activebackground="#117A65",
    activeforeground="white",
    relief="flat",
    cursor="hand2",
    command=show_scan_comparison,
    padx=15,
    pady=7
)
comparison_button.pack(side="left", padx=5)

analytics_button = tk.Button(
    options_row,
    text="ANALYTICS",
    font=("Arial", 10, "bold"),
    bg="#D35400",
    fg="white",
    activebackground="#A04000",
    activeforeground="white",
    relief="flat",
    cursor="hand2",
    command=show_analytics_dashboard,
    padx=15,
    pady=7
)
analytics_button.pack(side="left", padx=5)

# ==========================================
# STATUS AND PROGRESS
# ==========================================

status_frame = tk.Frame(root, bg=BG_COLOR)
status_frame.pack(fill="x", padx=30, pady=5)

status_label = tk.Label(
    status_frame,
    text="Ready to scan.",
    font=("Arial", 10, "bold"),
    bg=BG_COLOR,
    fg=TEXT_COLOR
)
status_label.pack(anchor="w")

progress_bar = ttk.Progressbar(
    status_frame,
    mode="indeterminate",
    style="TProgressbar"
)
progress_bar.pack(fill="x", pady=8)

# ==========================================
# RESULTS TABLE
# ==========================================

tk.Label(
    root,
    text="SCAN RESULTS",
    font=("Arial", 13, "bold"),
    bg=BG_COLOR,
    fg=TEXT_COLOR
).pack(anchor="w", padx=30, pady=(12, 5))

table_frame = tk.Frame(root, bg=PANEL_COLOR)
table_frame.pack(
    fill="both",
    expand=True,
    padx=25,
    pady=5
)

columns = (
    "Port",
    "Service",
    "Status",
    "Risk Level",
    "Detection Confidence"
)

results_table = ttk.Treeview(
    table_frame,
    columns=columns,
    show="headings",
    height=10
)

column_widths = {
    "Port": 90,
    "Service": 150,
    "Status": 120,
    "Risk Level": 140,
    "Detection Confidence": 220
}

for column in columns:
    results_table.heading(column, text=column.upper())
    results_table.column(
        column,
        anchor="center",
        width=column_widths[column]
    )

results_table.tag_configure(
    "HIGH",
    background="#FCE4E4",
    foreground="#C0392B"
)

results_table.tag_configure(
    "MEDIUM",
    background="#FFF0D5",
    foreground="#A65E00"
)

results_table.tag_configure(
    "LOW",
    background="#DDF5E5",
    foreground="#196F3D"
)

results_table.tag_configure(
    "UNKNOWN",
    background="#E5E7E9",
    foreground="#34495E"
)

scrollbar = ttk.Scrollbar(
    table_frame,
    orient="vertical",
    command=results_table.yview
)

results_table.configure(
    yscrollcommand=scrollbar.set
)

results_table.pack(
    side="left",
    fill="both",
    expand=True,
    padx=5,
    pady=5
)

results_table.bind(
    "<<TreeviewSelect>>",
    show_port_details
)

scrollbar.pack(side="right", fill="y", pady=5)

# ==========================================
# SECURITY SUMMARY
# ==========================================

summary_frame = tk.Frame(
    root,
    bg=PANEL_COLOR,
    padx=15,
    pady=15
)
summary_frame.pack(fill="x", padx=25, pady=12)

tk.Label(
    summary_frame,
    text="SECURITY RISK SUMMARY",
    font=("Arial", 12, "bold"),
    bg=PANEL_COLOR,
    fg=TEXT_COLOR
).pack()

summary_label = tk.Label(
    summary_frame,
    text="No scan results available yet.",
    font=("Arial", 10),
    bg=PANEL_COLOR,
    fg=TEXT_COLOR,
    wraplength=950
)
summary_label.pack(pady=8)

# ==========================================
# REPORT BUTTON
# ==========================================

report_buttons_frame = tk.Frame(root, bg=BG_COLOR)
report_buttons_frame.pack(pady=12)

report_button = tk.Button(
    report_buttons_frame,
    text="GENERATE ALL REPORTS",
    font=("Arial", 10, "bold"),
    bg=LOW_COLOR,
    fg="white",
    activebackground="#219150",
    activeforeground="white",
    relief="flat",
    cursor="hand2",
    command=save_reports,
    padx=22,
    pady=10,
    state="disabled"
)
report_button.pack(side="left", padx=8)

pdf_button = tk.Button(
    report_buttons_frame,
    text="EXPORT PDF ONLY",
    font=("Arial", 10, "bold"),
    bg="#8E44AD",
    fg="white",
    activebackground="#71368A",
    activeforeground="white",
    relief="flat",
    cursor="hand2",
    command=export_pdf_only,
    padx=22,
    pady=10,
    state="disabled"
)
pdf_button.pack(side="left", padx=8)

# ==========================================
# FOOTER
# ==========================================

tk.Label(
    root,
    text="Python-Based Network Security Scanner | Educational Project",
    font=("Arial", 9),
    bg=BG_COLOR,
    fg="#AAB7C4"
).pack(pady=(0, 12))

# ==========================================
# START GUI
# ==========================================

root.mainloop()
