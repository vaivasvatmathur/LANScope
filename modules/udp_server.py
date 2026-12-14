
import socket
import ipaddress
import threading


HOST = "127.0.0.1"
PORT = 9999


def start_udp_server(host=HOST, port=PORT, stop_event=None):
    """
    Start a UDP echo server.

    Args:
        host (str): IPv4 address to bind to.
        port (int): UDP port.
        stop_event (threading.Event): Optional event used
            to request a graceful shutdown.

    The default server listens only on localhost.
    """

    # Validate host.
    if not isinstance(host, str) or not host.strip():
        raise ValueError("Host must be a valid IPv4 address.")

    try:
        ipaddress.IPv4Address(host)
    except ipaddress.AddressValueError:
        raise ValueError("Host must be a valid IPv4 address.")

    # Validate port.
    if (
        isinstance(port, bool)
        or not isinstance(port, int)
        or not 1 <= port <= 65535
    ):
        raise ValueError("Port must be between 1 and 65535.")

    # Validate stop event.
    if stop_event is not None and not isinstance(
        stop_event, threading.Event
    ):
        # threading.Event() returns an instance of Event's class.
        raise ValueError("stop_event must be a threading.Event.")

    server = socket.socket(
        socket.AF_INET,
        socket.SOCK_DGRAM
    )

    try:
        server.bind((host, port))

        # Periodically check whether shutdown was requested.
        server.settimeout(1.0)

        print(f"UDP Server listening on {host}:{port}")
        print("Waiting for UDP messages...")

        while True:

            if stop_event is not None and stop_event.is_set():
                break

            try:
                data, client_address = server.recvfrom(65507)

            except socket.timeout:
                continue

            except OSError:
                if stop_event is not None and stop_event.is_set():
                    break
                raise

            # Decode safely, even if the message contains
            # invalid UTF-8 bytes.
            message = data.decode("utf-8", errors="replace")

            print(
                f"\nReceived from {client_address}: {message}"
            )

            response = "UDP message received successfully"

            try:
                server.sendto(
                    response.encode("utf-8"),
                    client_address
                )

            except OSError as error:
                print(f"Failed to send UDP response: {error}")

    except OSError as error:
        raise RuntimeError(
            f"UDP server could not start or continue: {error}"
        ) from error

    except KeyboardInterrupt:
        print("\nUDP Server stopped.")

    finally:
        server.close()
        print("UDP Server socket closed.")


if __name__ == "__main__":
    start_udp_server()
