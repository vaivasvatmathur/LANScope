
import socket


HOST = "0.0.0.0"
PORT = 9999


def start_udp_server():

    server = socket.socket(
        socket.AF_INET,
        socket.SOCK_DGRAM
    )

    server.bind((HOST, PORT))

    print(f"UDP Server listening on port {PORT}")
    print("Waiting for UDP messages...")

    try:
        while True:

            data, client_address = server.recvfrom(1024)

            message = data.decode("utf-8")

            print(f"\nReceived from {client_address}: {message}")

            response = "UDP message received successfully"

            server.sendto(
                response.encode("utf-8"),
                client_address
            )

    except KeyboardInterrupt:
        print("\nUDP Server stopped.")

    finally:
        server.close()


if __name__ == "__main__":
    start_udp_server()
