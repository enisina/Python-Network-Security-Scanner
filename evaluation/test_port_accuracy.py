"""
TCP Port Detection Accuracy Evaluation
Python-Based Network Security Scanner
"""

import socket
import sys
import time
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from scanner.port_scanner import scan_ports

TARGET = "127.0.0.1"
SCAN_TIMEOUT = 0.5


def create_open_listener():
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind((TARGET, 0))
    listener.listen(5)
    return listener, listener.getsockname()[1]


def find_closed_port(excluded):
    for _ in range(50):
        temporary = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            temporary.bind((TARGET, 0))
            port = temporary.getsockname()[1]
        finally:
            temporary.close()

        if port in excluded:
            continue

        probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        probe.settimeout(0.2)
        try:
            result = probe.connect_ex((TARGET, port))
        finally:
            probe.close()

        if result != 0:
            return port

    raise RuntimeError("Could not find a closed localhost port.")


def calculate_metrics(tp, fp, tn, fn):
    total = tp + fp + tn + fn
    accuracy = (tp + tn) / total if total else 0
    precision = tp / (tp + fp) if tp + fp else 0
    recall = tp / (tp + fn) if tp + fn else 0
    f1 = (
        2 * precision * recall / (precision + recall)
        if precision + recall else 0
    )
    return accuracy, precision, recall, f1


def main():
    listeners = []
    start = time.perf_counter()

    try:
        open_ports = set()

        for _ in range(2):
            listener, port = create_open_listener()
            listeners.append(listener)
            open_ports.add(port)

        closed_ports = set()

        for _ in range(2):
            port = find_closed_port(open_ports | closed_ports)
            closed_ports.add(port)

        test_ports = sorted(open_ports | closed_ports)

        print("\n" + "=" * 55)
        print("TCP PORT DETECTION ACCURACY EVALUATION")
        print("=" * 55)
        print("Target:", TARGET)
        print("Known open ports:", sorted(open_ports))
        print("Known closed ports:", sorted(closed_ports))
        print("Total test ports:", len(test_ports))
        print("-" * 55)

        findings = scan_ports(TARGET, test_ports, timeout=SCAN_TIMEOUT)

        detected = {
            item["port"]
            for item in findings
            if item.get("status") == "OPEN"
        }

        tp = len(open_ports & detected)
        fn = len(open_ports - detected)
        fp = len(closed_ports & detected)
        tn = len(closed_ports - detected)

        accuracy, precision, recall, f1 = calculate_metrics(
            tp, fp, tn, fn
        )

        elapsed = time.perf_counter() - start
        passed = detected == open_ports

        print("\n" + "=" * 55)
        print("EVALUATION RESULTS")
        print("=" * 55)
        print(f"True Positives (TP):  {tp}")
        print(f"False Positives (FP): {fp}")
        print(f"True Negatives (TN):  {tn}")
        print(f"False Negatives (FN): {fn}")
        print("-" * 55)
        print(f"Accuracy:  {accuracy * 100:.2f}%")
        print(f"Precision: {precision * 100:.2f}%")
        print(f"Recall:    {recall * 100:.2f}%")
        print(f"F1-score:  {f1 * 100:.2f}%")
        print(f"Elapsed time: {elapsed:.3f} seconds")
        print("-" * 55)

        if passed:
            print("RESULT: PASS")
            print("All known open ports were detected.")
            print("No known closed ports were reported as open.")
        else:
            print("RESULT: FAIL")
            print("Expected and detected open ports differ.")
            print("Expected:", sorted(open_ports))
            print("Detected:", sorted(detected))

        print("=" * 55)
        return 0 if passed else 1

    finally:
        for listener in listeners:
            listener.close()


if __name__ == "__main__":
    raise SystemExit(main())
