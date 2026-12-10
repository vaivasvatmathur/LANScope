
import psutil
import socket


def get_network_interfaces():
    """
    Retrieves information about all network interfaces.
    """

    interfaces = psutil.net_if_addrs()
    interface_stats = psutil.net_if_stats()

    network_data = []

    for interface_name, addresses in interfaces.items():

        stats = interface_stats.get(interface_name)

        interface_info = {
            "interface": interface_name,
            "status": "Active" if stats and stats.isup else "Inactive",
            "speed": stats.speed if stats else 0,
            "ipv4": None,
            "ipv6": None,
            "mac": None,
            "subnet_mask": None
        }

        for address in addresses:

            if address.family == socket.AF_INET:
                interface_info["ipv4"] = address.address
                interface_info["subnet_mask"] = address.netmask

            elif address.family == socket.AF_INET6:
                interface_info["ipv6"] = address.address

            elif hasattr(psutil, "AF_LINK") and address.family == psutil.AF_LINK:
                interface_info["mac"] = address.address

        network_data.append(interface_info)

    return network_data


if __name__ == "__main__":

    interfaces = get_network_interfaces()

    for interface in interfaces:
        print("-" * 50)
        for key, value in interface.items():
            print(f"{key}: {value}")
