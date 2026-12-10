
import socket
import time
import ipaddress


def send_udp_message(target_ip, port, message, timeout=3):
    """
    Send a UDP message and wait for a response.
    """

    try:
        # Validate IPv4 address
        ipaddress.IPv4Address(target_ip)

        # Validate port
        if not isinstance(port, int) or not 1 <= port <= 65535:
            raise ValueError("Port must be between 1 and 65535")

        if not isinstance(message, str) or not message.strip():
            raise ValueError("Message cannot be empty")

        client = socket.socket(
            socket.AF_INET,
            socket.SOCK_DGRAM
        )

        client.settimeout(timeout)

        start_time = time.perf_counter()

        # Send UDP datagram
        client.sendto(
            message.encode("utf-8"),
            (target_ip, port)
        )

        # Receive server response
        data, server_address = client.recvfrom(1024)

        end_time = time.perf_counter()

        response_time = round(
            (end_time - start_time) * 1000, 2
        )

        return {
            "target_ip": target_ip,
            "port": port,
            "sent_message": message,
            "received_message": data.decode("utf-8", errors="replace"),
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
        if 'client' in locals():
            client.close()


if __name__ == "__main__":

    target = input("Enter destination IPv4 address: ").strip()

    message = input("Enter UDP message: ").strip()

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
