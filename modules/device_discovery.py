
import ipaddress
from datetime import datetime

from scapy.all import ARP, Ether, srp

from modules.network_info import get_network_interfaces


def get_local_network(interface_name="Wi-Fi"):
    """
    Identifies the IPv4 network associated
    with the selected active interface.
    """

    interfaces = get_network_interfaces()

    for interface in interfaces:

        if interface["interface"] == interface_name:

            if interface["status"] != "Active":
                raise RuntimeError("Selected interface is inactive.")

            ipv4 = interface["ipv4"]
            subnet_mask = interface["subnet_mask"]

            if not ipv4 or not subnet_mask:
                raise RuntimeError("IPv4 configuration unavailable.")

            if ipv4.startswith("169.254.") or ipv4 == "127.0.0.1":
                raise RuntimeError("Selected interface has no usable LAN IPv4.")

            network = ipaddress.ip_interface(
                f"{ipv4}/{subnet_mask}"
            ).network

            return network

    raise RuntimeError(
        f"Interface '{interface_name}' was not found."
    )


def discover_devices(interface_name="Wi-Fi", timeout=3):
    """
    Discovers devices on the selected local network
    using ARP requests.
    """

    network = get_local_network(interface_name)

    print(f"Scanning network: {network}")

    arp_request = ARP(pdst=str(network))

    broadcast = Ether(
        dst="ff:ff:ff:ff:ff:ff"
    )

    arp_packet = broadcast / arp_request

    answered, unanswered = srp(
        arp_packet,
        timeout=timeout,
        verbose=False
    )

    devices = []

    for sent, received in answered:

        device = {
            "ip": received.psrc,
            "mac": received.hwsrc,
            "discovered_at": datetime.now().strftime(
                "%Y-%m-%d %H:%M:%S"
            )
        }

        devices.append(device)

    return devices


if __name__ == "__main__":

    try:

        devices = discover_devices()

        print("\nDiscovered Devices")
        print("=" * 65)

        for device in devices:

            print(f"IP Address : {device['ip']}")
            print(f"MAC Address: {device['mac']}")
            print(f"Discovered : {device['discovered_at']}")
            print("-" * 65)

        print(f"\nTotal devices discovered: {len(devices)}")

    except Exception as error:

        print(f"Discovery failed: {error}")
