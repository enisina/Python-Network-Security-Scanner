"""
TCP Scan Repeatability Evaluation
Python-Based Network Security Scanner

Run:
    python .\evaluation\test_scan_repeatability.py
"""

import socket
import statistics
import sys
import threading
import time
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from scanner.port_scanner import scan_ports

TARGET = "127.0.0.1"
REPETITIONS = 10
TIMEOUT = 0.5


def start_test_server():
    """Start a localhost TCP server that continuously accepts connections."""

    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((TARGET, 0))
    server.listen(20)
    server.settimeout(0.2)

    stop_event = threading.Event()

    def accept_connections():
        while not stop_event.is_set():
            try:
                connection, _ = server.accept()
                connection.close()
            except socket.timeout:
                continue
            except OSError:
                break

    thread = threading.Thread(
        target=accept_connections,
        daemon=True
    )
    thread.start()

    return server, thread, stop_event, server.getsockname()[1]


def find_closed_ports(open_ports, count=2):
    """Find localhost ports that refuse TCP connections."""

    closed_ports = []

    for port in range(40000, 50000):
        if port in open_ports:
            continue

        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as check:
            check.settimeout(0.2)
            result = check.connect_ex((TARGET, port))

        if result != 0:
            closed_ports.append(port)

        if len(closed_ports) == count:
            return closed_ports

    raise RuntimeError("Could not find enough non-connectable test ports.")


def main():
    servers = []
    threads = []
    stop_events = []

    try:
        print("\n" + "=" * 65)
        print("TCP SCAN REPEATABILITY EVALUATION")
        print("=" * 65)

        # Start two independent known-open TCP servers.
        open_ports = []

        for _ in range(2):
            server, thread, stop_event, port = start_test_server()
            servers.append(server)
            threads.append(thread)
            stop_events.append(stop_event)
            open_ports.append(port)

        closed_ports = find_closed_ports(open_ports)

        test_ports = sorted(open_ports + closed_ports)
        expected_open = set(open_ports)

        print("Target:", TARGET)
        print("Known open ports:", sorted(open_ports))
        print("Known closed ports:", sorted(closed_ports))
        print("Total test ports:", len(test_ports))
        print("Repetitions:", REPETITIONS)
        print("Timeout:", TIMEOUT)
        print("=" * 65)

        # Independently verify the open servers before scanning.
        for port in open_ports:
            with socket.create_connection((TARGET, port), timeout=1):
                pass

        run_results = []
        durations = []

        for run_number in range(1, REPETITIONS + 1):
            print(f"\nREPEATABILITY RUN {run_number}/{REPETITIONS}")
            print("-" * 65)

            start = time.perf_counter()

            findings = scan_ports(
                TARGET,
                test_ports,
                timeout=TIMEOUT
            )

            duration = time.perf_counter() - start

            detected_open = {
                finding["port"]
                for finding in findings
            }

            true_positives = len(detected_open & expected_open)
            false_positives = len(detected_open - expected_open)
            false_negatives = len(expected_open - detected_open)

            passed = detected_open == expected_open

            durations.append(duration)
            run_results.append({
                "run": run_number,
                "detected": detected_open,
                "true_positives": true_positives,
                "false_positives": false_positives,
                "false_negatives": false_negatives,
                "passed": passed
            })

            print("Expected open ports:", sorted(expected_open))
            print("Detected open ports:", sorted(detected_open))
            print(f"True positives: {true_positives}")
            print(f"False positives: {false_positives}")
            print(f"False negatives: {false_negatives}")
            print(f"Duration: {duration:.3f} seconds")
            print("Result:", "PASS" if passed else "FAIL")

        # Calculate overall repeatability.
        successful_runs = sum(
            result["passed"] for result in run_results
        )

        repeatability = (
            successful_runs / REPETITIONS
        ) * 100

        average_duration = statistics.mean(durations)

        print("\n" + "=" * 65)
        print("FINAL REPEATABILITY SUMMARY")
        print("=" * 65)

        print("Total runs:", REPETITIONS)
        print("Successful runs:", successful_runs)
        print("Failed runs:", REPETITIONS - successful_runs)
        print(f"Repeatability: {repeatability:.2f}%")
        print(f"Average scan duration: {average_duration:.3f} seconds")
        print("Expected open ports:", sorted(expected_open))

        print("\nRUN RESULTS")
        print("-" * 65)

        for result in run_results:
            print(
                f"Run {result['run']}: "
                f"TP={result['true_positives']} | "
                f"FP={result['false_positives']} | "
                f"FN={result['false_negatives']} | "
                f"{'PASS' if result['passed'] else 'FAIL'}"
            )

        print("=" * 65)

        if successful_runs == REPETITIONS:
            print("OVERALL RESULT: PASS")
            return 0

        print("OVERALL RESULT: REVIEW REQUIRED")
        return 1

    finally:
        for stop_event in stop_events:
            stop_event.set()

        for server in servers:
            server.close()

        for thread in threads:
            thread.join(timeout=1)


if __name__ == "__main__":
    raise SystemExit(main())
