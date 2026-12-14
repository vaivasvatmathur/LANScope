
import subprocess
import re
import ipaddress
import platform
import socket


def analyze_route(destination, max_hops=15, timeout_ms=1000):
    """
    Traces the network route to an IPv4/IPv6 address or hostname.

    Supports Windows, Linux and macOS.

    Returns hop information and whether the destination was reached.
    """

    # Standard failure response
    def failure(message):
        return {
            "destination": destination,
            "status": "Failed",
            "hops": [],
            "trace_complete": False,
            "error": message
        }

    # Validate destination
    if not isinstance(destination, str):
        return failure("Destination must be an IP address or hostname.")

    destination = destination.strip()

    if not destination:
        return failure("Destination cannot be empty.")

    # Validate hop count
    if (
        isinstance(max_hops, bool)
        or not isinstance(max_hops, int)
        or not 1 <= max_hops <= 30
    ):
        return failure("Maximum hops must be an integer between 1 and 30.")

    # Validate timeout
    if (
        isinstance(timeout_ms, bool)
        or not isinstance(timeout_ms, int)
        or not 100 <= timeout_ms <= 5000
    ):
        return failure("Timeout must be an integer between 100 and 5000 ms.")

    operating_system = platform.system().lower()

    if operating_system not in ("windows", "linux", "darwin"):
        return failure(
            f"Unsupported operating system: {platform.system()}"
        )

    try:
        # Resolve destination addresses for accurate completion detection
        destination_ips = set()

        try:
            literal_ip = ipaddress.ip_address(destination)
            destination_ips.add(str(literal_ip))

        except ValueError:
            try:
                resolved_addresses = socket.getaddrinfo(
                    destination,
                    None,
                    socket.AF_UNSPEC,
                    socket.SOCK_DGRAM
                )

                for address_info in resolved_addresses:
                    resolved_ip = address_info[4][0].split("%")[0]

                    try:
                        destination_ips.add(
                            str(ipaddress.ip_address(resolved_ip))
                        )
                    except ValueError:
                        continue

            except socket.gaierror:
                # Let traceroute provide its own DNS/error output.
                pass

        # Build OS-specific traceroute command
        if operating_system == "windows":

            command = [
                "tracert",
                "-d",
                "-h", str(max_hops),
                "-w", str(timeout_ms),
                destination
            ]

        else:

            timeout_seconds = max(0.1, timeout_ms / 1000)

            command = [
                "traceroute",
                "-n",
                "-m", str(max_hops),
                "-q", "3",
                "-w", str(timeout_seconds),
                destination
            ]

        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=(max_hops * 3 * timeout_ms / 1000) + 15
        )

        output = result.stdout + "\n" + result.stderr

        # Extract the actual destination IP selected by traceroute
        if operating_system == "windows":

            destination_match = re.search(
                r"Tracing route to .+?\[([0-9a-fA-F:.]+)\]",
                output,
                re.IGNORECASE
            )

        else:

            destination_match = re.search(
                r"traceroute to .+?\s+\(([0-9a-fA-F:.]+)\)",
                output,
                re.IGNORECASE
            )

        if destination_match:

            try:
                destination_ips.add(
                    str(ipaddress.ip_address(destination_match.group(1)))
                )
            except ValueError:
                pass

        hops = []

        for line in output.splitlines():

            match = re.match(r"^\s*(\d+)\s+(.*)$", line)

            if not match:
                continue

            hop_number = int(match.group(1))
            hop_data = match.group(2)

            # Extract response times
            time_matches = re.findall(
                r"(<\s*1|\d+(?:\.\d+)?)\s*ms",
                hop_data,
                re.IGNORECASE
            )

            response_times = []

            for value in time_matches:

                if "<" in value:
                    response_times.append(0.5)
                else:
                    response_times.append(float(value))

            # Extract IPv4 and IPv6 addresses
            addresses = []

            for token in hop_data.split():

                token = token.strip("[](),")

                # Remove IPv6 zone identifiers
                token = token.split("%")[0]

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

        # Determine whether the actual destination was reached
        trace_complete = any(
            address in destination_ips
            for hop in hops
            for address in hop["ip_addresses"]
        )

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
        return failure("Traceroute operation timed out.")

    except FileNotFoundError:

        utility = (
            "tracert"
            if operating_system == "windows"
            else "traceroute"
        )

        return failure(
            f"{utility} utility was not found. "
            "Make sure it is installed and available in PATH."
        )

    except OSError as error:
        return failure(str(error))

    except Exception as error:
        return failure(str(error))
