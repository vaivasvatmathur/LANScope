
import subprocess
import re
import statistics
import ipaddress
import platform
import math


def monitor_network_performance(destination, packet_count=10, timeout_ms=1000):
    """
    Measures network performance using ICMP ping.

    Supports Windows, Linux and macOS.

    Returns latency, packet loss, jitter, and connectivity statistics.
    """

    try:
        # Validate destination type
        if not isinstance(destination, str):
            raise ValueError("Destination must be a valid IP address.")

        destination = destination.strip()

        if not destination:
            raise ValueError("Destination cannot be empty.")

        # Validate IPv4 or IPv6 address
        try:
            ipaddress.ip_address(destination)
        except ValueError:
            raise ValueError("Please enter a valid IPv4 or IPv6 address.")

        # Validate packet count
        if (
            isinstance(packet_count, bool)
            or not isinstance(packet_count, int)
            or not 1 <= packet_count <= 50
        ):
            raise ValueError("Packet count must be an integer between 1 and 50.")

        # Validate timeout
        if (
            isinstance(timeout_ms, bool)
            or not isinstance(timeout_ms, int)
            or not 100 <= timeout_ms <= 5000
        ):
            raise ValueError("Timeout must be an integer between 100 and 5000 ms.")

        operating_system = platform.system().lower()

        # Build OS-specific ping command
        if operating_system == "windows":

            command = [
                "ping",
                "-n", str(packet_count),
                "-w", str(timeout_ms),
                destination
            ]

        elif operating_system == "linux":

            timeout_seconds = math.ceil(timeout_ms / 1000)

            command = [
                "ping",
                "-c", str(packet_count),
                "-W", str(timeout_seconds),
                destination
            ]

        elif operating_system == "darwin":

            command = [
                "ping",
                "-c", str(packet_count),
                "-W", str(timeout_ms),
                destination
            ]

        else:
            raise RuntimeError(
                f"Unsupported operating system: {platform.system()}"
            )

        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=(packet_count * (timeout_ms / 1000 + 2)) + 5
        )

        output = result.stdout + result.stderr

        # Extract normal successful response times
        latency_matches = re.findall(
            r"time\s*=\s*(\d+(?:\.\d+)?)\s*ms",
            output,
            re.IGNORECASE
        )

        latency_values = [
            float(value) for value in latency_matches
        ]

        # Handle Windows responses reported as time<1ms
        if operating_system == "windows":

            less_than_one = len(
                re.findall(
                    r"time\s*<\s*1\s*ms",
                    output,
                    re.IGNORECASE
                )
            )

            latency_values.extend([0.5] * less_than_one)

        received = min(len(latency_values), packet_count)
        latency_values = latency_values[:received]

        lost = packet_count - received

        packet_loss = (lost / packet_count) * 100

        if received > 0:

            average_latency = statistics.mean(latency_values)
            minimum_latency = min(latency_values)
            maximum_latency = max(latency_values)

            # Mean absolute difference between consecutive successful RTTs
            if received > 1:

                differences = [
                    abs(latency_values[i] - latency_values[i - 1])
                    for i in range(1, received)
                ]

                jitter = statistics.mean(differences)

            else:
                jitter = 0.0

            connectivity = "Connected"

        else:

            average_latency = None
            minimum_latency = None
            maximum_latency = None
            jitter = None
            connectivity = "Unreachable"

        return {
            "destination": destination,
            "status": connectivity,
            "packets_sent": packet_count,
            "packets_received": received,
            "packets_lost": lost,
            "packet_loss_percent": round(packet_loss, 2),
            "average_latency_ms": round(average_latency, 2) if average_latency is not None else None,
            "minimum_latency_ms": round(minimum_latency, 2) if minimum_latency is not None else None,
            "maximum_latency_ms": round(maximum_latency, 2) if maximum_latency is not None else None,
            "jitter_ms": round(jitter, 2) if jitter is not None else None
        }

    except (ValueError, subprocess.TimeoutExpired, RuntimeError, FileNotFoundError) as error:

        return {
            "destination": destination,
            "status": "Error",
            "error": str(error)
        }

    except Exception as error:

        return {
            "destination": destination,
            "status": "Error",
            "error": str(error)
        }
