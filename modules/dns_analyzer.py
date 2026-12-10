
import socket
import time


def analyze_dns(hostname):
    """
    Resolve a hostname into IPv4 and IPv6 addresses
    and measure DNS resolution time.
    """

    hostname = hostname.strip()

    if not hostname:
        return {
            "hostname": hostname,
            "status": "Failed",
            "addresses": [],
            "response_time_ms": None,
            "error": "Hostname cannot be empty"
        }

    start_time = time.perf_counter()

    try:
        results = socket.getaddrinfo(
            hostname,
            None,
            family=socket.AF_UNSPEC,
            type=socket.SOCK_STREAM
        )

        response_time = (
            time.perf_counter() - start_time
        ) * 1000

        addresses = []
        seen = set()

        for result in results:
            family = result[0]
            ip_address = result[4][0]

            if ip_address in seen:
                continue

            seen.add(ip_address)

            if family == socket.AF_INET:
                ip_version = "IPv4"

            elif family == socket.AF_INET6:
                ip_version = "IPv6"

            else:
                continue

            addresses.append({
                "ip_version": ip_version,
                "ip_address": ip_address
            })

        return {
            "hostname": hostname,
            "status": "Success" if addresses else "Failed",
            "addresses": addresses,
            "response_time_ms": round(response_time, 2),
            "error": None if addresses else "No IP addresses found"
        }

    except socket.gaierror as error:
        return {
            "hostname": hostname,
            "status": "Failed",
            "addresses": [],
            "response_time_ms": None,
            "error": str(error)
        }

    except OSError as error:
        return {
            "hostname": hostname,
            "status": "Failed",
            "addresses": [],
            "response_time_ms": None,
            "error": str(error)
        }
