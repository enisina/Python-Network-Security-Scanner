"""
TCP Scanning Performance Evaluation
Python-Based Network Security Scanner

Run:
    python .\evaluation\test_scanning_performance.py
"""

import socket
import statistics
import time
import sys
import threading
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from scanner.port_scanner import scan_ports

TARGET = "127.0.0.1"
PORT_COUNTS = [100, 500, 1000]
REPETITIONS = 3
TIMEOUT = 0.2


def create_test_server():
    """Start a temporary localhost TCP server."""
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((TARGET, 0))
    server.listen(50)
    server.settimeout(0.2)

    stop_event = threading.Event()

    def accept_connections():
        """Continuously accept and close incoming TCP connections."""
        while not stop_event.is_set():
            try:
                connection, _ = server.accept()
                connection.close()
            except socket.timeout:
                continue
            except OSError:
                break

    server_thread = threading.Thread(
        target=accept_connections,
        daemon=True
    )
    server_thread.start()

    return server, server_thread, stop_event, server.getsockname()[1]


def generate_test_ports(server_port, count):
    """Generate unique test ports including the known open port."""
    ports = {server_port}

    for port in range(40000, 40000 + count * 2):
        if port != server_port:
            ports.add(port)

        if len(ports) == count:
            break

    if len(ports) != count:
        raise RuntimeError("Could not generate enough unique test ports.")

    return sorted(ports)


def run_performance_test(ports):
    """Measure one complete scanner execution."""
    start = time.perf_counter()

    findings = scan_ports(
        TARGET,
        ports,
        timeout=TIMEOUT
    )

    duration = time.perf_counter() - start

    return duration, len(findings)


def main():
    server, server_thread, stop_event, server_port = create_test_server()

    results = []

    try:
        print("\n" + "=" * 65)
        print("TCP SCANNING PERFORMANCE EVALUATION")
        print("=" * 65)
        print("Target:", TARGET)
        print("Repetitions per configuration:", REPETITIONS)
        print("Timeout:", TIMEOUT)
        print("Known open test port:", server_port)
        print("Background connection handling: ENABLED")
        print("=" * 65)

        for count in PORT_COUNTS:
            ports = generate_test_ports(server_port, count)

            durations = []
            open_counts = []

            print(f"\nTEST: {count} PORTS")
            print("-" * 65)

            for repetition in range(1, REPETITIONS + 1):
                duration, open_count = run_performance_test(ports)

                durations.append(duration)
                open_counts.append(open_count)

                print(
                    f"Run {repetition}: "
                    f"{duration:.3f} seconds | "
                    f"Open ports: {open_count}"
                )

            average = statistics.mean(durations)
            minimum = min(durations)
            maximum = max(durations)

            result = {
                "ports": count,
                "average": average,
                "minimum": minimum,
                "maximum": maximum,
                "open_counts": open_counts
            }

            results.append(result)

            print("-" * 65)
            print(f"Average: {average:.3f} seconds")
            print(f"Minimum: {minimum:.3f} seconds")
            print(f"Maximum: {maximum:.3f} seconds")
            print(f"Average time per port: {average / count:.6f} seconds")

        print("\n" + "=" * 65)
        print("FINAL PERFORMANCE SUMMARY")
        print("=" * 65)

        print(
            f"{'Ports':<12}"
            f"{'Average (s)':<16}"
            f"{'Minimum (s)':<16}"
            f"{'Maximum (s)':<16}"
            f"{'Open detected'}"
        )

        for result in results:
            print(
                f"{result['ports']:<12}"
                f"{result['average']:<16.3f}"
                f"{result['minimum']:<16.3f}"
                f"{result['maximum']:<16.3f}"
                f"{result['open_counts']}"
            )

        print("=" * 65)
        print("PERFORMANCE EVALUATION COMPLETED")

        return 0

    finally:
        stop_event.set()
        server.close()
        server_thread.join(timeout=1)


if __name__ == "__main__":
    raise SystemExit(main())
