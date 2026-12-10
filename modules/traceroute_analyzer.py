
import subprocess
import re
import ipaddress


def analyze_route(destination, max_hops=15, timeout_ms=1000):
    """
    Trace the network route to a destination using
    the Windows tracert utility.
    """

    destination = destination.strip()

    if not destination:
        return {
            "destination": destination,
            "status": "Failed",
            "hops": [],
            "trace_complete": False,
            "error": "Destination cannot be empty"
        }

    if not 1 <= max_hops <= 30:
        return {
            "destination": destination,
            "status": "Failed",
            "hops": [],
            "trace_complete": False,
            "error": "Maximum hops must be between 1 and 30"
        }

    if not 100 <= timeout_ms <= 5000:
        return {
            "destination": destination,
            "status": "Failed",
            "hops": [],
            "trace_complete": False,
            "error": "Timeout must be between 100 and 5000 ms"
        }

    command = [
        "tracert",
        "-d",
        "-h", str(max_hops),
        "-w", str(timeout_ms),
        destination
    ]

    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=(max_hops * 3 * timeout_ms / 1000) + 15
        )

        output = result.stdout + "\n" + result.stderr

        hops = []

        for line in output.splitlines():

            match = re.match(r"^\s*(\d+)\s+(.*)$", line)

            if not match:
                continue

            hop_number = int(match.group(1))
            hop_data = match.group(2)

            # Extract response times.
            time_matches = re.findall(
                r"(<\s*1|\d+)\s*ms",
                hop_data
            )

            response_times = []

            for value in time_matches:
                if "<" in value:
                    response_times.append(0.5)
                else:
                    response_times.append(float(value))

            # Extract IP addresses from the hop output.
            addresses = []

            for token in hop_data.split():
                token = token.strip("[](),")

                try:
                    address = str(ipaddress.ip_address(token))

                    if address not in addresses:
                        addresses.append(address)

                except ValueError:
                    continue

            average_time = None

            if response_times:
                average_time = round(
                    sum(response_times) / len(response_times),
                    2
                )

            hops.append({
                "hop_number": hop_number,
                "ip_addresses": addresses,
                "response_times_ms": response_times,
                "average_time_ms": average_time,
                "timed_out": not bool(addresses)
            })

        trace_complete = "Trace complete." in output

        if trace_complete:
            status = "Completed"
        elif hops:
            status = "Finished - Destination not confirmed"
        else:
            status = "Failed"

        return {
            "destination": destination,
            "status": status,
            "hops": hops,
            "trace_complete": trace_complete,
            "error": None if hops else output.strip()
        }

    except subprocess.TimeoutExpired:
        return {
            "destination": destination,
            "status": "Failed",
            "hops": [],
            "trace_complete": False,
            "error": "Traceroute operation timed out"
        }

    except FileNotFoundError:
        return {
            "destination": destination,
            "status": "Failed",
            "hops": [],
            "trace_complete": False,
            "error": "Windows tracert utility was not found"
        }

    except OSError as error:
        return {
            "destination": destination,
            "status": "Failed",
            "hops": [],
            "trace_complete": False,
            "error": str(error)
        }
