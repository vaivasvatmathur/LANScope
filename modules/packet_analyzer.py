
from collections import Counter

from scapy.all import (
    sniff,
    Ether,
    ARP,
    IP,
    IPv6,
    ICMP,
    TCP,
    UDP
)

from scapy.layers.inet6 import (
    ICMPv6Unknown,
    ICMPv6EchoRequest,
    ICMPv6EchoReply
)

from scapy.error import Scapy_Exception


def analyze_packet(packet):
    """
    Extract network information from a captured packet.

    Supports Ethernet, ARP, IPv4, IPv6, ICMP, ICMPv6,
    TCP and UDP.
    """

    packet_info = {
        "source_mac": None,
        "destination_mac": None,
        "source_ip": None,
        "destination_ip": None,
        "protocol": "Other",
        "source_port": None,
        "destination_port": None,
        "icmp_type": None,
        "icmp_code": None,
        "tcp_flags": None,
        "packet_length": len(packet),
        "summary": packet.summary()
    }

    # Ethernet information
    if Ether in packet:
        packet_info["source_mac"] = packet[Ether].src
        packet_info["destination_mac"] = packet[Ether].dst

    # ARP packets
    if ARP in packet:

        packet_info["protocol"] = "ARP"
        packet_info["source_ip"] = packet[ARP].psrc
        packet_info["destination_ip"] = packet[ARP].pdst

    # IPv4 packets
    elif IP in packet:

        packet_info["source_ip"] = packet[IP].src
        packet_info["destination_ip"] = packet[IP].dst

        if ICMP in packet:

            packet_info["protocol"] = "ICMP"
            packet_info["icmp_type"] = packet[ICMP].type
            packet_info["icmp_code"] = packet[ICMP].code

        elif TCP in packet:

            packet_info["protocol"] = "TCP"
            packet_info["source_port"] = packet[TCP].sport
            packet_info["destination_port"] = packet[TCP].dport
            packet_info["tcp_flags"] = str(packet[TCP].flags)

        elif UDP in packet:

            packet_info["protocol"] = "UDP"
            packet_info["source_port"] = packet[UDP].sport
            packet_info["destination_port"] = packet[UDP].dport

        else:
            packet_info["protocol"] = "IPv4 - Other"

    # IPv6 packets
    elif IPv6 in packet:

        packet_info["source_ip"] = packet[IPv6].src
        packet_info["destination_ip"] = packet[IPv6].dst

        if ICMPv6EchoRequest in packet:

            packet_info["protocol"] = "ICMPv6"
            packet_info["icmp_type"] = packet[ICMPv6EchoRequest].type
            packet_info["icmp_code"] = packet[ICMPv6EchoRequest].code

        elif ICMPv6EchoReply in packet:

            packet_info["protocol"] = "ICMPv6"
            packet_info["icmp_type"] = packet[ICMPv6EchoReply].type
            packet_info["icmp_code"] = packet[ICMPv6EchoReply].code

        elif ICMPv6Unknown in packet:

            packet_info["protocol"] = "ICMPv6"
            packet_info["icmp_type"] = packet[ICMPv6Unknown].type
            packet_info["icmp_code"] = packet[ICMPv6Unknown].code

        elif TCP in packet:

            packet_info["protocol"] = "TCP"
            packet_info["source_port"] = packet[TCP].sport
            packet_info["destination_port"] = packet[TCP].dport
            packet_info["tcp_flags"] = str(packet[TCP].flags)

        elif UDP in packet:

            packet_info["protocol"] = "UDP"
            packet_info["source_port"] = packet[UDP].sport
            packet_info["destination_port"] = packet[UDP].dport

        else:
            packet_info["protocol"] = "IPv6 - Other"

    return packet_info


def capture_packets(
    packet_count=10,
    timeout=15,
    packet_filter=None,
    interface=None
):
    """
    Capture network packets using Scapy.

    packet_count:
        Number of packets to capture (1-1000).

    timeout:
        Maximum capture duration in seconds (1-300).

    packet_filter:
        Optional BPF filter expression.

    interface:
        Optional Scapy interface name.
    """

    # Validate packet count
    if (
        isinstance(packet_count, bool)
        or not isinstance(packet_count, int)
        or not 1 <= packet_count <= 1000
    ):
        raise ValueError(
            "Packet count must be an integer between 1 and 1000."
        )

    # Validate timeout
    if (
        isinstance(timeout, bool)
        or not isinstance(timeout, (int, float))
        or not 1 <= timeout <= 300
    ):
        raise ValueError(
            "Timeout must be between 1 and 300 seconds."
        )

    # Validate packet filter
    if packet_filter is not None:

        if not isinstance(packet_filter, str):
            raise ValueError(
                "Packet filter must be a string or None."
            )

        packet_filter = packet_filter.strip()

        if not packet_filter:
            raise ValueError(
                "Packet filter cannot be empty."
            )

    # Validate interface
    if interface is not None:

        if not isinstance(interface, str) or not interface.strip():
            raise ValueError(
                "Interface must be a non-empty string or None."
            )

        interface = interface.strip()

    captured_packets = []

    def packet_callback(packet):
        captured_packets.append(analyze_packet(packet))

    try:

        sniff(
            iface=interface,
            prn=packet_callback,
            count=packet_count,
            timeout=timeout,
            store=False,
            filter=packet_filter
        )

    except PermissionError as error:

        raise RuntimeError(
            "Packet capture requires administrator/root privileges. "
            "Run LANScope with the required permissions."
        ) from error

    except Scapy_Exception as error:

        raise RuntimeError(
            "Scapy packet capture failed. Check the selected interface, "
            "BPF filter, and packet capture driver."
        ) from error

    except OSError as error:

        raise RuntimeError(
            "Packet capture failed. Check that the capture driver "
            "and packet capture permissions are available."
        ) from error

    return captured_packets


def get_protocol_statistics(packets):
    """
    Calculate the number of captured packets per protocol.
    """

    protocol_counts = Counter(
        packet["protocol"] for packet in packets
    )

    return dict(protocol_counts)
