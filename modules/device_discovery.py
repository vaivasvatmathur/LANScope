
import ipaddress
from datetime import datetime

from scapy.all import ARP, Ether, srp, conf

from modules.network_info import get_network_interfaces


def get_local_network(interface_name):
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

            address = ipaddress.ip_address(ipv4)

            if address.is_loopback or address.is_link_local:
                raise RuntimeError(
                    "Selected interface has no usable LAN IPv4."
                )

            network = ipaddress.ip_interface(
                f"{ipv4}/{subnet_mask}"
            ).network

            return network, ipv4

    raise RuntimeError(
        f"Interface '{interface_name}' was not found."
    )


def get_scapy_interface(ipv4):
    """
    Finds the Scapy interface matching the selected
    network adapter's IPv4 address.
    """

    for iface in conf.ifaces.values():

        if iface.ip == ipv4:
            return iface.network_name

    raise RuntimeError(
    f"Scapy interface not found for IPv4 address '{ipv4}'. "
    "Check that the network adapter is available and that "
    "the required packet capture driver (Npcap on Windows "
    "or libpcap on Linux/macOS) is installed."
)


def discover_devices(interface_name, timeout=3):
    """
    Discovers devices on the selected local network
    using ARP requests.
    """

    if not interface_name:
        raise ValueError("A network interface must be selected.")

    network, ipv4 = get_local_network(interface_name)

    scapy_interface = get_scapy_interface(ipv4)

    print(f"Selected interface: {interface_name}")
    print(f"Selected IPv4: {ipv4}")
    print(f"Scanning network: {network}")
    print(f"Scapy interface: {scapy_interface}")

    arp_request = ARP(pdst=str(network))

    broadcast = Ether(
        dst="ff:ff:ff:ff:ff:ff"
    )

    arp_packet = broadcast / arp_request

    answered, _ = srp(
        arp_packet,
        iface=scapy_interface,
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

        interfaces = get_network_interfaces()

        usable_interfaces = [
            interface for interface in interfaces
            if interface["status"] == "Active"
            and interface["ipv4"]
            and not ipaddress.ip_address(
                interface["ipv4"]
            ).is_loopback
            and not ipaddress.ip_address(
                interface["ipv4"]
            ).is_link_local
        ]

        if not usable_interfaces:
            raise RuntimeError("No usable network interface found.")

        selected_interface = usable_interfaces[0]["interface"]

        devices = discover_devices(selected_interface)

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
