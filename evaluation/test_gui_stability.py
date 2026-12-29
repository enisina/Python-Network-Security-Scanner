# ==========================================================
# PYTHON NETWORK SECURITY SCANNER
# TEST 7: GUI STABILITY EVALUATION
# ==========================================================

import ast
import subprocess
import sys
import time
from pathlib import Path
from types import SimpleNamespace


PROJECT_ROOT = Path(__file__).resolve().parents[1]
GUI_FILE = PROJECT_ROOT / "gui.py"

passed = 0
failed = 0


def check(description, condition):
    global passed, failed

    if condition:
        passed += 1
        print(f"PASS - {description}")
    else:
        failed += 1
        print(f"FAIL - {description}")


print("\nPYTHON NETWORK SECURITY SCANNER")
print("TEST 7: GUI STABILITY EVALUATION")
print("=" * 60)


# ----------------------------------------------------------
# LOAD AND PARSE GUI SOURCE
# ----------------------------------------------------------

try:
    source = GUI_FILE.read_text(encoding="utf-8-sig")
    tree = ast.parse(source)
    check("GUI source file exists and parses successfully", True)
except Exception as error:
    check("GUI source file exists and parses successfully", False)
    print(f"ERROR: {error}")
    sys.exit(1)


functions = {
    node.name: node
    for node in ast.walk(tree)
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
}

check("start_scan function exists", "start_scan" in functions)
check("perform_scan function exists", "perform_scan" in functions)
check("display_results function exists", "display_results" in functions)
check("show_scan_error function exists", "show_scan_error" in functions)
check("show_scan_history function exists", "show_scan_history" in functions)
check("show_scan_comparison function exists", "show_scan_comparison" in functions)
check("show_analytics_dashboard function exists", "show_analytics_dashboard" in functions)
check("save_reports function exists", "save_reports" in functions)
check("export_pdf_only function exists", "export_pdf_only" in functions)


# ----------------------------------------------------------
# GUI CONFIGURATION AND COMPONENTS
# ----------------------------------------------------------

print("\nTEST 1: GUI CONFIGURATION AND COMPONENTS")
print("=" * 60)

constants = {
    node.targets[0].id: node.value
    for node in tree.body
    if isinstance(node, ast.Assign)
    and len(node.targets) == 1
    and isinstance(node.targets[0], ast.Name)
}

check("GUI uses localhost-only target",
      "ALLOWED_TARGET" in constants
      and ast.literal_eval(constants["ALLOWED_TARGET"]) == "127.0.0.1")

check("Maximum scan range is 1000 ports",
      "MAX_PORT_RANGE" in constants
      and ast.literal_eval(constants["MAX_PORT_RANGE"]) == 1000)

check("Minimum timeout is 0.2 seconds",
      "MIN_TIMEOUT" in constants
      and ast.literal_eval(constants["MIN_TIMEOUT"]) == 0.2)

check("Maximum timeout is 5 seconds",
      "MAX_TIMEOUT" in constants
      and ast.literal_eval(constants["MAX_TIMEOUT"]) == 5.0)

for component in [
    "target_entry",
    "start_port_entry",
    "end_port_entry",
    "timeout_entry",
    "scan_button",
    "history_button",
    "comparison_button",
    "analytics_button",
    "results_table",
    "summary_label",
    "status_label",
    "progress_bar",
    "report_button",
    "pdf_button",
]:
    check(f"GUI component {component} is defined",
          component in {
              node.targets[0].id
              for node in ast.walk(tree)
              if isinstance(node, ast.Assign)
              and len(node.targets) == 1
              and isinstance(node.targets[0], ast.Name)
          })


# ----------------------------------------------------------
# INPUT VALIDATION USING MOCKED GUI CONTROLS
# ----------------------------------------------------------

print("\nTEST 2: GUI INPUT VALIDATION")
print("=" * 60)


class FakeEntry:
    def __init__(self, value):
        self.value = str(value)

    def get(self):
        return self.value


class FakeWidget:
    def __init__(self):
        self.values = []
        self.deleted = False

    def config(self, **kwargs):
        self.values.append(kwargs)

    def cget(self, key):
        return ""

    def delete(self, *args):
        self.deleted = True

    def get_children(self):
        return []

    def start(self, *args):
        self.values.append({"started": True})

    def stop(self):
        self.values.append({"stopped": True})


class FakeMessageBox:
    def __init__(self):
        self.errors = []
        self.warnings = []

    def showerror(self, title, message):
        self.errors.append((title, message))

    def showwarning(self, title, message):
        self.warnings.append((title, message))


class FakeThread:
    calls = []

    def __init__(self, target, args, daemon):
        self.target = target
        self.args = args
        self.daemon = daemon

    def start(self):
        FakeThread.calls.append(self)


message_box = FakeMessageBox()

namespace = {
    "ALLOWED_TARGET": "127.0.0.1",
    "ACCENT_COLOR": "#3498DB",
    "HIGH_COLOR": "#E74C3C",
    "MAX_PORT_RANGE": 1000,
    "MIN_TIMEOUT": 0.2,
    "MAX_TIMEOUT": 5.0,
    "scan_completed": False,
    "security_results": [],
    "total_ports_scanned": 0,
    "scan_duration_seconds": 0.0,
    "current_scan_id": None,
    "target_entry": FakeEntry("127.0.0.1"),
    "start_port_entry": FakeEntry("1"),
    "end_port_entry": FakeEntry("10"),
    "timeout_entry": FakeEntry("1"),
    "scan_button": FakeWidget(),
    "report_button": FakeWidget(),
    "pdf_button": FakeWidget(),
    "results_table": FakeWidget(),
    "summary_label": FakeWidget(),
    "status_label": FakeWidget(),
    "progress_bar": FakeWidget(),
    "messagebox": message_box,
    "threading": SimpleNamespace(Thread=FakeThread),
    "perform_scan": lambda *args: None,
}

try:
    start_scan_code = compile(
        ast.Module(body=[functions["start_scan"]], type_ignores=[]),
        str(GUI_FILE),
        "exec"
    )
    exec(start_scan_code, namespace)

    perform_scan_code = compile(
        ast.Module(body=[functions["perform_scan"]], type_ignores=[]),
        str(GUI_FILE),
        "exec"
    )
    exec(perform_scan_code, namespace)

    start_scan = namespace["start_scan"]

    check("Input validation function can be loaded", True)
except Exception as error:
    check("Input validation function can be loaded", False)
    print(f"ERROR: {error}")
    sys.exit(1)


def reset_inputs(target="127.0.0.1", start="1", end="10", timeout="1"):
    namespace["target_entry"] = FakeEntry(target)
    namespace["start_port_entry"] = FakeEntry(start)
    namespace["end_port_entry"] = FakeEntry(end)
    namespace["timeout_entry"] = FakeEntry(timeout)


def run_invalid_case(description, target, start, end, timeout):
    reset_inputs(target, start, end, timeout)
    previous_errors = len(message_box.errors)
    previous_warnings = len(message_box.warnings)
    previous_threads = len(FakeThread.calls)

    start_scan()

    rejected = (
        len(message_box.errors) + len(message_box.warnings)
        > previous_errors + previous_warnings
    )

    check(description, rejected and len(FakeThread.calls) == previous_threads)


run_invalid_case(
    "Non-localhost target is rejected",
    "192.168.1.1", "1", "10", "1"
)

run_invalid_case(
    "Invalid start port is rejected",
    "127.0.0.1", "0", "10", "1"
)

run_invalid_case(
    "Port above 65535 is rejected",
    "127.0.0.1", "1", "65536", "1"
)

run_invalid_case(
    "Start port greater than end port is rejected",
    "127.0.0.1", "100", "10", "1"
)

run_invalid_case(
    "Scan range exceeding 1000 ports is rejected",
    "127.0.0.1", "1", "1001", "1"
)

run_invalid_case(
    "Timeout below 0.2 seconds is rejected",
    "127.0.0.1", "1", "10", "0.1"
)

run_invalid_case(
    "Timeout above 5 seconds is rejected",
    "127.0.0.1", "1", "10", "5.1"
)

run_invalid_case(
    "Non-numeric port input is rejected",
    "127.0.0.1", "abc", "10", "1"
)

run_invalid_case(
    "Non-numeric timeout input is rejected",
    "127.0.0.1", "1", "10", "abc"
)


# ----------------------------------------------------------
# VALID INPUT AND BACKGROUND THREAD
# ----------------------------------------------------------

print("\nTEST 3: BACKGROUND SCAN EXECUTION")
print("=" * 60)

reset_inputs("127.0.0.1", "10", "20", "0.5")

previous_threads = len(FakeThread.calls)
start_scan()

check(
    "Valid localhost scan starts a background thread",
    len(FakeThread.calls) == previous_threads + 1
)

if FakeThread.calls:
    thread = FakeThread.calls[-1]

    check("Background thread uses perform_scan",
          thread.target.__name__ == "perform_scan")

    check("Background thread receives correct scan arguments",
          thread.args == ("127.0.0.1", list(range(10, 21)), 0.5))

    check("Background thread is configured as daemon",
          thread.daemon is True)

check("Scan button is disabled during scanning",
      namespace["scan_button"].values[-1].get("state") == "disabled")

check("Report buttons are disabled during scanning",
      namespace["report_button"].values[-1].get("state") == "disabled"
      and namespace["pdf_button"].values[-1].get("state") == "disabled")


# ----------------------------------------------------------
# BACKGROUND WORKER AND EVENT SCHEDULING
# ----------------------------------------------------------

print("\nTEST 4: SCAN WORKER AND EVENT SCHEDULING")
print("=" * 60)


class FakeRoot:
    def __init__(self):
        self.calls = []

    def after(self, delay, callback, *args):
        self.calls.append((delay, callback, args))


root = FakeRoot()

worker_namespace = {
    "time": time,
    "scan_ports": lambda target, ports, timeout: [
        {"port": 80, "service": "HTTP", "status": "OPEN"}
    ],
    "analyze_open_ports": lambda findings: findings,
    "root": root,
    "display_results": lambda *args: None,
    "show_scan_error": lambda *args: None,
}

worker_code = compile(
    ast.Module(body=[functions["perform_scan"]], type_ignores=[]),
    str(GUI_FILE),
    "exec"
)
exec(worker_code, worker_namespace)

worker_namespace["perform_scan"](
    "127.0.0.1", [80], 0.5
)

check("Successful worker schedules GUI result update",
      len(root.calls) == 1
      and root.calls[0][1] is worker_namespace["display_results"])

check("Result callback receives findings and scan metrics",
      len(root.calls) == 1
      and len(root.calls[0][2]) == 3
      and root.calls[0][2][1] == 1
      and root.calls[0][2][0][0]["port"] == 80)

root.calls.clear()

worker_namespace["scan_ports"] = lambda *args: (
    (_ for _ in ()).throw(RuntimeError("Controlled test error"))
)

worker_namespace["perform_scan"](
    "127.0.0.1", [80], 0.5
)

check("Worker exception schedules GUI error handler",
      len(root.calls) == 1
      and root.calls[0][1] is worker_namespace["show_scan_error"])

check("Worker error message is preserved",
      len(root.calls) == 1
      and root.calls[0][2] == ("Controlled test error",))


# ----------------------------------------------------------
# ERROR RECOVERY
# ----------------------------------------------------------

print("\nTEST 5: GUI ERROR RECOVERY")
print("=" * 60)

error_namespace = {
    "scan_completed": True,
    "security_results": [{"port": 80}],
    "total_ports_scanned": 10,
    "scan_duration_seconds": 1.0,
    "progress_bar": FakeWidget(),
    "status_label": FakeWidget(),
    "scan_button": FakeWidget(),
    "report_button": FakeWidget(),
    "pdf_button": FakeWidget(),
    "messagebox": message_box,
    "HIGH_COLOR": "#E74C3C",
}

error_code = compile(
    ast.Module(body=[functions["show_scan_error"]], type_ignores=[]),
    str(GUI_FILE),
    "exec"
)
exec(error_code, error_namespace)

previous_errors = len(message_box.errors)
error_namespace["show_scan_error"]("Controlled GUI error")

check("Scan failure resets completion status",
      error_namespace["scan_completed"] is False)

check("Scan failure clears previous results",
      error_namespace["security_results"] == []
      and error_namespace["total_ports_scanned"] == 0)

check("Progress indicator stops after failure",
      error_namespace["progress_bar"].values[-1].get("stopped") is True)

check("Scan button is re-enabled after failure",
      error_namespace["scan_button"].values[-1].get("state") == "normal")

check("Report buttons remain disabled after failure",
      error_namespace["report_button"].values[-1].get("state") == "disabled"
      and error_namespace["pdf_button"].values[-1].get("state") == "disabled")

check("GUI displays the scan error",
      len(message_box.errors) == previous_errors + 1
      and message_box.errors[-1][1] == "Controlled GUI error")


# ----------------------------------------------------------
# REPORT AND DATABASE INTEGRATION
# ----------------------------------------------------------

print("\nTEST 6: REPORT AND DATABASE INTEGRATION")
print("=" * 60)

source_checks = [
    ("Scan completion saves records to SQLite", "save_scan"),
    ("Scan history retrieves database records", "get_scan_history"),
    ("Scan details can be retrieved", "get_scan_details"),
    ("Scan comparison uses database integration", "compare_scans"),
    ("Analytics uses database integration", "get_scan_analytics"),
    ("JSON and TXT report generation is connected", "generate_reports"),
    ("PDF report generation is connected", "generate_pdf_report"),
    ("Risk summary calculation is connected", "calculate_summary"),
]

for description, name in source_checks:
    check(description, name in source)

check(
    "GUI contains report generation availability checks",
    "No Scan Available" in source
)

check(
    "GUI contains dedicated PDF export",
    "EXPORT PDF ONLY" in source
)


# ----------------------------------------------------------
# REAL TKINTER GUI STARTUP
# ----------------------------------------------------------

print("\nTEST 7: REAL TKINTER GUI STARTUP")
print("=" * 60)

startup_code = r'''
import runpy
import tkinter as tk

tk.Tk.mainloop = lambda self: self.after(300, self.destroy)

runpy.run_path("gui.py", run_name="__main__")
print("GUI_STARTUP_SUCCESS")
'''

try:
    result = subprocess.run(
        [sys.executable, "-c", startup_code],
        cwd=PROJECT_ROOT,
        capture_output=True,
        text=True,
        timeout=15
    )

    check(
        "Real Tkinter GUI initializes and exits cleanly",
        result.returncode == 0
        and "GUI_STARTUP_SUCCESS" in result.stdout
    )

    if result.returncode != 0:
        print("GUI startup error:")
        print(result.stderr[-2000:])

except subprocess.TimeoutExpired:
    check("Real Tkinter GUI initializes and exits cleanly", False)
    print("ERROR: GUI startup test exceeded 15 seconds.")

except Exception as error:
    check("Real Tkinter GUI initializes and exits cleanly", False)
    print(f"ERROR: {error}")


# ----------------------------------------------------------
# FINAL RESULTS
# ----------------------------------------------------------

total = passed + failed

print("\n" + "=" * 60)
print("TEST 7 FINAL RESULTS")
print("=" * 60)

print(f"Passed: {passed}")
print(f"Failed: {failed}")
print(f"Total:  {total}")

if total:
    print(f"Pass rate: {(passed / total) * 100:.2f}%")

if failed == 0:
    print("\nALL GUI STABILITY EVALUATION TESTS PASSED!")
else:
    print("\nGUI STABILITY EVALUATION HAS FAILURES.")
    sys.exit(1)

print("\nNo production GUI code or project database was modified.")




