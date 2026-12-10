
import subprocess
import re
import statistics
import ipaddress


def monitor_network_performance(destination, packet_count=10, timeout_ms=1000):
    """
    Measures network performance using ICMP ping.

    Returns latency, packet loss, jitter, and connectivity statistics.
    """

    try:
        destination = destination.strip()

        if not destination:
            raise ValueError("Destination cannot be empty.")

        # Validate IPv4 or IPv6 address
        ipaddress.ip_address(destination)

        if not 1 <= packet_count <= 50:
            raise ValueError("Packet count must be between 1 and 50.")

        if not 100 <= timeout_ms <= 5000:
            raise ValueError("Timeout must be between 100 and 5000 ms.")

        command = [
            "ping",
            "-n", str(packet_count),
            "-w", str(timeout_ms),
            destination
        ]

        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=(packet_count * timeout_ms / 1000) + 10
        )

        output = result.stdout + result.stderr

        # Extract successful response times
        latency_values = []

        for line in output.splitlines():
            match = re.search(r"time[=<]\s*(\d+)\s*ms", line, re.IGNORECASE)

            if match:
                latency_values.append(float(match.group(1)))
            elif re.search(r"time<1ms", line, re.IGNORECASE):
                latency_values.append(0.5)

        received = len(latency_values)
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
            "minimum_latency_ms": minimum_latency,
            "maximum_latency_ms": maximum_latency,
            "jitter_ms": round(jitter, 2) if jitter is not None else None
        }

    except (ValueError, subprocess.TimeoutExpired) as error:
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
