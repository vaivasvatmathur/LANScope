
import socket
import time
import re
import threading


def analyze_dns(hostname, timeout=5):
    """
    Resolve a hostname into IPv4 and IPv6 addresses
    and measure DNS resolution time.

    Supports Windows, Linux and macOS.

    Args:
        hostname (str): Hostname to resolve.
        timeout (int | float): Maximum wait time in seconds.

    Returns:
        dict: DNS resolution status, addresses,
              response time and error information.
    """

    # Validate hostname type.
    if not isinstance(hostname, str):
        hostname = ""

        return {
            "hostname": hostname,
            "status": "Failed",
            "addresses": [],
            "response_time_ms": None,
            "error": "Hostname must be a string."
        }

    hostname = hostname.strip()

    # Validate empty hostname.
    if not hostname:
        return {
            "hostname": hostname,
            "status": "Failed",
            "addresses": [],
            "response_time_ms": None,
            "error": "Hostname cannot be empty."
        }

    # Validate timeout.
    if (
        isinstance(timeout, bool)
        or not isinstance(timeout, (int, float))
        or not 0.1 <= timeout <= 30
    ):
        return {
            "hostname": hostname,
            "status": "Failed",
            "addresses": [],
            "response_time_ms": None,
            "error": "Timeout must be between 0.1 and 30 seconds."
        }

    # Validate hostname format.
    if len(hostname) > 253:
        return {
            "hostname": hostname,
            "status": "Failed",
            "addresses": [],
            "response_time_ms": None,
            "error": "Hostname is too long."
        }

    # Permit IP addresses as valid DNS lookup targets.
    try:
        socket.inet_pton(socket.AF_INET, hostname)
        valid_ip = True
    except OSError:
        valid_ip = False

    if not valid_ip:
        try:
            socket.inet_pton(socket.AF_INET6, hostname)
            valid_ip = True
        except OSError:
            valid_ip = False

    if not valid_ip:
        hostname_pattern = re.compile(
            r"^(?=.{1,253}$)"
            r"(?:[a-zA-Z0-9]"
            r"(?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?"
            r")(?:\."
            r"[a-zA-Z0-9]"
            r"(?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?"
            r")*\.?$"
        )

        if not hostname_pattern.fullmatch(hostname):
            return {
                "hostname": hostname,
                "status": "Failed",
                "addresses": [],
                "response_time_ms": None,
                "error": "Invalid hostname format."
            }

    start_time = time.perf_counter()

    result_container = {}

    def resolve_hostname():
        try:
            result_container["results"] = socket.getaddrinfo(
                hostname,
                None,
                family=socket.AF_UNSPEC,
                type=socket.SOCK_STREAM
            )
        except Exception as error:
            result_container["error"] = error

    # Run DNS resolution separately so the dashboard can
    # stop waiting after the configured timeout.
    resolver_thread = threading.Thread(
        target=resolve_hostname,
        daemon=True
    )

    resolver_thread.start()
    resolver_thread.join(timeout)

    response_time = (
        time.perf_counter() - start_time
    ) * 1000

    # Handle timeout.
    if resolver_thread.is_alive():
        return {
            "hostname": hostname,
            "status": "Failed",
            "addresses": [],
            "response_time_ms": round(response_time, 2),
            "error": "DNS resolution timed out."
        }

    # Handle resolution errors.
    if "error" in result_container:
        error = result_container["error"]

        return {
            "hostname": hostname,
            "status": "Failed",
            "addresses": [],
            "response_time_ms": round(response_time, 2),
            "error": str(error)
        }

    results = result_container.get("results", [])

    addresses = []
    seen = set()

    for result in results:

        family = result[0]
        ip_address = result[4][0]

        if ip_address in seen:
            continue

        if family == socket.AF_INET:
            ip_version = "IPv4"

        elif family == socket.AF_INET6:
            ip_version = "IPv6"

        else:
            continue

        seen.add(ip_address)

        addresses.append({
            "ip_version": ip_version,
            "ip_address": ip_address
        })

    return {
        "hostname": hostname,
        "status": "Success" if addresses else "Failed",
        "addresses": addresses,
        "response_time_ms": round(response_time, 2),
        "error": None if addresses else "No IP addresses found."
    }
