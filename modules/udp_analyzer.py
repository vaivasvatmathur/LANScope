
import socket
import time
import ipaddress


def send_udp_message(target_ip, port, message, timeout=3):
    """
    Sends a UDP message and waits for a response.

    Supports Windows, Linux and macOS.
    """

    client = None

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

        # Validate message
        if not isinstance(message, str) or not message.strip():
            raise ValueError("Message cannot be empty.")

        # Encode message
        encoded_message = message.encode("utf-8")

        if len(encoded_message) > 65507:
            raise ValueError(
                "UDP message exceeds the maximum IPv4 payload size."
            )

        # Validate timeout
        if (
            isinstance(timeout, bool)
            or not isinstance(timeout, (int, float))
            or not 0.1 <= timeout <= 30
        ):
            raise ValueError(
                "Timeout must be between 0.1 and 30 seconds."
            )

        # Create UDP socket
        client = socket.socket(
            socket.AF_INET,
            socket.SOCK_DGRAM
        )

        client.settimeout(timeout)

        start_time = time.perf_counter()

        # Send UDP datagram
        client.sendto(
            encoded_message,
            (target_ip, port)
        )

        # Receive server response
        data, server_address = client.recvfrom(65507)

        end_time = time.perf_counter()

        response_time = round(
            (end_time - start_time) * 1000,
            2
        )

        return {
            "target_ip": target_ip,
            "port": port,
            "sent_message": message,
            "received_message": data.decode(
                "utf-8",
                errors="replace"
            ),
            "status": "Response received",
            "response_time_ms": response_time
        }

    except socket.timeout:
        return {
            "target_ip": target_ip,
            "port": port,
            "sent_message": message,
            "received_message": None,
            "status": "Timeout - No response received",
            "response_time_ms": None
        }

    except ConnectionResetError as error:
        return {
            "target_ip": target_ip,
            "port": port,
            "sent_message": message,
            "received_message": None,
            "status": "Port Unreachable - No UDP response",
            "response_time_ms": None,
            "message": str(error)
        }

    except (ValueError, OSError) as error:
        return {
            "target_ip": target_ip,
            "port": port,
            "sent_message": message,
            "received_message": None,
            "status": "Error",
            "response_time_ms": None,
            "message": str(error)
        }

    finally:
        if client is not None:
            client.close()


if __name__ == "__main__":

    target = input(
        "Enter destination IPv4 address: "
    ).strip()

    message = input(
        "Enter UDP message: "
    ).strip()

    result = send_udp_message(
        target,
        9999,
        message
    )

    print("\nUDP Communication Report")
    print("=" * 45)

    for key, value in result.items():
        print(f"{key}: {value}")

    print("=" * 45)
