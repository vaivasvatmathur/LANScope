
import socket
import time
import ipaddress


def check_tcp_connection(target_ip, port, timeout=3):
    """
    Tests TCP connectivity to a target IPv4 address and port.
    Supports Windows, Linux and macOS.
    """

    sock = None

    try:
        # Validate IPv4 address
        try:
            ipaddress.IPv4Address(target_ip)
        except ipaddress.AddressValueError:
            raise ValueError("Please enter a valid IPv4 address.")

        # Validate port
        if (
            isinstance(port, bool)
            or not isinstance(port, int)
            or not 1 <= port <= 65535
        ):
            raise ValueError("Port must be between 1 and 65535.")

        # Validate timeout
        if (
            isinstance(timeout, bool)
            or not isinstance(timeout, (int, float))
            or not 0.1 <= timeout <= 30
        ):
            raise ValueError(
                "Timeout must be between 0.1 and 30 seconds."
            )

        start_time = time.perf_counter()

        # Create TCP socket
        sock = socket.socket(
            socket.AF_INET,
            socket.SOCK_STREAM
        )

        sock.settimeout(timeout)

        # Attempt TCP connection
        result = sock.connect_ex((target_ip, port))

        end_time = time.perf_counter()

        response_time = round(
            (end_time - start_time) * 1000,
            2
        )

        if result == 0:
            status = "Open"
            message = "TCP connection successful"
        else:
            status = "Closed or filtered"
            message = "TCP connection could not be established"

        return {
            "target_ip": target_ip,
            "port": port,
            "status": status,
            "response_time_ms": response_time,
            "message": message
        }

    except (ValueError, OSError) as error:
        return {
            "target_ip": target_ip,
            "port": port,
            "status": "Error",
            "response_time_ms": None,
            "message": str(error)
        }

    finally:
        if sock is not None:
            sock.close()


# Common TCP ports and their associated services
COMMON_TCP_PORTS = {
    21: "FTP",
    22: "SSH",
    53: "DNS",
    80: "HTTP",
    443: "HTTPS",
    3306: "MySQL",
    5432: "PostgreSQL",
    8501: "Streamlit"
}


def analyze_common_ports(target_ip, ports=None, timeout=3):
    """
    Tests a selected list of TCP ports on a destination.
    """

    if ports is None:
        ports = list(COMMON_TCP_PORTS.keys())

    results = []

    for port in ports:
        result = check_tcp_connection(
            target_ip,
            port,
            timeout
        )

        result["service"] = COMMON_TCP_PORTS.get(
            port, "Unknown"
        )

        results.append(result)

    return results


if __name__ == "__main__":

    print("\nTCP Port Analyzer")
    print("1. Check a single port")
    print("2. Check multiple common ports")

    choice = input("\nSelect option (1 or 2): ").strip()

    target = input(
        "Enter destination IPv4 address: "
    ).strip()

    if choice == "1":

        port_input = input(
            "Enter TCP port number: "
        ).strip()

        try:
            port = int(port_input)

            result = check_tcp_connection(
                target,
                port
            )

            print("\nTCP Connectivity Report")
            print("=" * 45)

            for key, value in result.items():
                print(f"{key}: {value}")

            print("=" * 45)

        except ValueError:
            print("Please enter a valid port number.")

    elif choice == "2":

        results = analyze_common_ports(target)

        print("\nTCP Multi-Port Analysis")
        print("=" * 75)

        print(
            f"{'PORT':<10}"
            f"{'SERVICE':<15}"
            f"{'STATUS':<25}"
            f"{'TIME (ms)':<15}"
        )

        print("-" * 75)

        for result in results:
            print(
                f"{result['port']:<10}"
                f"{result['service']:<15}"
                f"{result['status']:<25}"
                f"{str(result['response_time_ms']):<15}"
            )

        print("=" * 75)

    else:
        print("Invalid option. Select 1 or 2.")
