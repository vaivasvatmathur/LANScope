
import subprocess
import re
import ipaddress
import platform


def ping_device(target_ip, count=4, timeout_ms=1000):
    """
    Tests IPv4 connectivity using ICMP Echo Requests.

    Supports Windows, Linux and macOS.
    """

    # Validate destination IPv4 address
    try:
        ipaddress.IPv4Address(target_ip)
    except ipaddress.AddressValueError:
        raise ValueError("Please enter a valid IPv4 address.")

    if isinstance(count, bool) or not isinstance(count, int) or not 1 <= count <= 20:
        raise ValueError("Count must be between 1 and 20.")

    if isinstance(timeout_ms, bool) or not isinstance(timeout_ms, int) or not 100 <= timeout_ms <= 10000:
        raise ValueError("Timeout must be between 100 and 10000 ms.")

    operating_system = platform.system().lower()

    # Build OS-specific ping command
    if operating_system == "windows":

        command = [
            "ping",
            "-n", str(count),
            "-w", str(timeout_ms),
            target_ip
        ]

    elif operating_system == "linux":

        timeout_seconds = max(1, (timeout_ms + 999) // 1000)

        command = [
            "ping",
            "-c", str(count),
            "-W", str(timeout_seconds),
            target_ip
        ]

    elif operating_system == "darwin":

        command = [
            "ping",
            "-c", str(count),
            "-W", str(timeout_ms),
            target_ip
        ]

    else:
        raise RuntimeError(
            f"Unsupported operating system: {platform.system()}"
        )

    try:

        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=(count * (timeout_ms / 1000 + 2)) + 5
        )

        output = result.stdout + result.stderr

        # Count successful Echo Replies
        if operating_system == "windows":

            replies = re.findall(
                r"Reply from .*?: bytes=",
                output,
                re.IGNORECASE
            )

        else:

            replies = re.findall(
                r"bytes from ",
                output,
                re.IGNORECASE
            )

        received = len(replies)

        # Calculate packet loss
        packet_loss = (
            ((count - received) / count) * 100
        )

        # Extract average response time
        if operating_system == "windows":

            average_match = re.search(
                r"Average\s*=\s*(\d+)ms",
                output,
                re.IGNORECASE
            )

        else:

            average_match = re.search(
                r"=\s*[\d.]+/([\d.]+)/[\d.]+/",
                output
            )

        average_latency = (
            round(float(average_match.group(1)), 2)
            if average_match
            else None
        )

        # Extract individual response times
        if operating_system == "windows":

            response_times = re.findall(
                r"time[=<]\s*(\d+)ms",
                output,
                re.IGNORECASE
            )

        else:

            response_times = re.findall(
                r"time[=<]\s*([\d.]+)\s*ms",
                output,
                re.IGNORECASE
            )

        response_times = [
            float(value) if "." in value else int(value)
            for value in response_times
        ]

        return {
            "target_ip": target_ip,
            "status": "Reachable" if received > 0 else "No response",
            "packets_sent": count,
            "packets_received": received,
            "packet_loss": round(packet_loss, 2),
            "average_latency_ms": average_latency,
            "response_times_ms": response_times,
            "raw_output": output
        }

    except subprocess.TimeoutExpired:
        raise RuntimeError("Ping operation timed out.")

    except FileNotFoundError:
        raise RuntimeError(
            "Ping utility was not found. Make sure it is installed."
        )


if __name__ == "__main__":

    target = input("Enter destination IPv4 address: ")

    try:

        result = ping_device(target)

        print("\nICMP Connectivity Report")
        print("=" * 45)

        print("Destination:", result["target_ip"])
        print("Status:", result["status"])
        print("Packets sent:", result["packets_sent"])
        print("Packets received:", result["packets_received"])
        print("Packet loss:", result["packet_loss"], "%")
        print("Average latency:", result["average_latency_ms"], "ms")
        print("Individual response times:", result["response_times_ms"])

        print("=" * 45)

    except Exception as error:

        print("Error:", error)
