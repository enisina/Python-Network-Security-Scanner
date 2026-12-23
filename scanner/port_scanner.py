# ==========================================================
# PYTHON NETWORK SECURITY SCANNER
# ADVANCED TCP PORT AND SERVICE SCANNER
# Version 3.0
# ==========================================================

import socket
import time
from concurrent.futures import ThreadPoolExecutor, as_completed


# Keep the scanner restricted to localhost during development.
ALLOWED_TARGET = "127.0.0.1"

MAX_WORKERS = 20
DEFAULT_TIMEOUT = 0.5
PROBE_TIMEOUT = 1.0
MAX_BANNER_LENGTH = 512

CUSTOM_SERVICES = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    143: "IMAP",
    443: "HTTPS",
    3306: "MySQL",
    3389: "Remote Desktop",
    5000: "Development Server",
    8000: "HTTP Alternative"
}


def identify_service(port):
    """Return the conventional service associated with a TCP port."""

    if port in CUSTOM_SERVICES:
        return CUSTOM_SERVICES[port]

    try:
        return socket.getservbyport(port, "tcp").upper()
    except OSError:
        return "Unknown Service"


def detect_service(target, port, timeout=PROBE_TIMEOUT):
    """
    Perform limited, non-intrusive application-level detection.

    Returns:
        service: Detected or assumed service name.
        detection_method: How the service was identified.
        service_detected: Whether response evidence was received.
        banner: Limited response information.
        evidence: Explanation of the detection result.
    """

    assumed_service = identify_service(port)

    result = {
        "service": assumed_service,
        "detection_method": "Port-based guess",
        "service_detected": False,
        "banner": "",
        "evidence": (
            f"Port {port} is conventionally associated with "
            f"{assumed_service}. Application-level identification "
            "has not been confirmed."
        )
    }

    try:
        with socket.create_connection(
            (target, port),
            timeout=timeout
        ) as connection:

            connection.settimeout(timeout)

            # HTTP identification
            if port in (80, 5000, 8000, 8080, 8888):
                request = (
                    f"HEAD / HTTP/1.0\r\n"
                    f"Host: {target}\r\n"
                    f"Connection: close\r\n\r\n"
                )

                connection.sendall(request.encode("ascii"))
                response = connection.recv(MAX_BANNER_LENGTH)

                if response.startswith(b"HTTP/"):
                    banner = response.decode(
                        "utf-8", errors="replace"
                    ).strip()

                    first_line = banner.splitlines()[0]

                    return {
                        "service": "HTTP",
                        "detection_method": "HTTP response probe",
                        "service_detected": True,
                        "banner": first_line,
                        "evidence": (
                            "The endpoint returned an HTTP response. "
                            f"Response: {first_line}"
                        )
                    }

            # SSH identification
            elif port == 22:
                response = connection.recv(MAX_BANNER_LENGTH)

                if response.startswith(b"SSH-"):
                    banner = response.decode(
                        "utf-8", errors="replace"
                    ).strip()

                    return {
                        "service": "SSH",
                        "detection_method": "SSH banner",
                        "service_detected": True,
                        "banner": banner[:MAX_BANNER_LENGTH],
                        "evidence": "An SSH identification banner was received."
                    }

            # FTP identification
            elif port == 21:
                response = connection.recv(MAX_BANNER_LENGTH)

                if response.startswith(b"220"):
                    banner = response.decode(
                        "utf-8", errors="replace"
                    ).strip()

                    return {
                        "service": "FTP",
                        "detection_method": "FTP greeting",
                        "service_detected": True,
                        "banner": banner[:MAX_BANNER_LENGTH],
                        "evidence": "An FTP greeting was received."
                    }

            # SMTP identification
            elif port == 25:
                response = connection.recv(MAX_BANNER_LENGTH)

                if response.startswith(b"220"):
                    banner = response.decode(
                        "utf-8", errors="replace"
                    ).strip()

                    return {
                        "service": "SMTP",
                        "detection_method": "SMTP greeting",
                        "service_detected": True,
                        "banner": banner[:MAX_BANNER_LENGTH],
                        "evidence": "An SMTP greeting was received."
                    }

            # MySQL identification
            elif port == 3306:
                response = connection.recv(MAX_BANNER_LENGTH)

                if len(response) >= 5:
                    return {
                        "service": "MySQL",
                        "detection_method": "MySQL handshake response",
                        "service_detected": True,
                        "banner": (
                            f"MySQL protocol response received "
                            f"({len(response)} bytes)"
                        ),
                        "evidence": (
                            "The endpoint returned data consistent "
                            "with a MySQL protocol handshake."
                        )
                    }

    except (socket.timeout, TimeoutError):
        result["evidence"] += " The application probe timed out."

    except (ConnectionError, OSError):
        result["evidence"] += " No valid application response was obtained."

    return result


def scan_port(target, port, timeout=DEFAULT_TIMEOUT):
    """Check whether a TCP port accepts a connection."""

    try:
        with socket.socket(
            socket.AF_INET,
            socket.SOCK_STREAM
        ) as scanner:

            scanner.settimeout(timeout)

            result = scanner.connect_ex((target, port))

            if result == 0:
                return "OPEN"

            return "CLOSED OR UNAVAILABLE"

    except socket.timeout:
        return "TIMEOUT"

    except OSError:
        return "ERROR"


def _scan_single_port(target, port, timeout):
    """Scan one port and perform service detection if it is open."""

    status = scan_port(target, port, timeout)

    if status != "OPEN":
        return None, status

    detection = detect_service(target, port)

    finding = {
        "port": port,
        "service": detection["service"],
        "status": "OPEN",
        "detection_method": detection["detection_method"],
        "service_detected": detection["service_detected"],
        "banner": detection["banner"],
        "evidence": detection["evidence"]
    }

    return finding, "OPEN"


def scan_ports(target, ports, timeout=DEFAULT_TIMEOUT):
    """
    Scan TCP ports using bounded concurrency.

    Only localhost is permitted in this development version.
    """

    if target != ALLOWED_TARGET:
        raise ValueError(
            "Scanning is restricted to 127.0.0.1 during development."
        )

    ports = list(ports)

    if not ports:
        print("No ports were provided.")
        return []

    if any(
        not isinstance(port, int) or not 1 <= port <= 65535
        for port in ports
    ):
        raise ValueError("Ports must be integers between 1 and 65535.")

    if len(ports) != len(set(ports)):
        raise ValueError("Duplicate ports are not permitted.")

    if not isinstance(timeout, (int, float)) or not 0.1 <= timeout <= 5:
        raise ValueError("Timeout must be between 0.1 and 5 seconds.")

    print("\nStarting advanced network scan...")
    print("Target:", target)
    print("Ports:", len(ports))
    print("Timeout:", timeout)
    print("Maximum concurrent workers:", MAX_WORKERS)
    print("-" * 60)

    open_ports = []
    start_time = time.perf_counter()

    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as executor:

        futures = {
            executor.submit(
                _scan_single_port,
                target,
                port,
                timeout
            ): port
            for port in ports
        }

        completed = 0

        for future in as_completed(futures):
            port = futures[future]
            completed += 1

            try:
                finding, status = future.result()

                if finding:
                    open_ports.append(finding)

                    print(
                        f"[{completed}/{len(ports)}] "
                        f"Port {port}: OPEN - "
                        f"{finding['service']} "
                        f"({finding['detection_method']})"
                    )

                else:
                    print(
                        f"[{completed}/{len(ports)}] "
                        f"Port {port}: {status}"
                    )

            except Exception as error:
                print(
                    f"[{completed}/{len(ports)}] "
                    f"Port {port}: ERROR - {error}"
                )

    open_ports.sort(key=lambda item: item["port"])

    duration = time.perf_counter() - start_time

    print("-" * 60)
    print("Scan completed!")
    print("Open ports:", len(open_ports))
    print(f"Duration: {duration:.2f} seconds")

    return open_ports


# ==========================================================
# END OF ADVANCED PORT SCANNER
# ==========================================================
