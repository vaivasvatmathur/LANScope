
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


def analyze_packet(packet):
    """
    Extract network information from a captured packet.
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

    # Ethernet Layer
    if Ether in packet:
        packet_info["source_mac"] = packet[Ether].src
        packet_info["destination_mac"] = packet[Ether].dst

    # ARP Protocol
    if ARP in packet:
        packet_info["protocol"] = "ARP"
        packet_info["source_ip"] = packet[ARP].psrc
        packet_info["destination_ip"] = packet[ARP].pdst

    # IPv4 Protocol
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

    # IPv6 Protocol
    elif IPv6 in packet:
        packet_info["source_ip"] = packet[IPv6].src
        packet_info["destination_ip"] = packet[IPv6].dst

        if TCP in packet:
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


def capture_packets(packet_count=10, timeout=15, packet_filter=None):
    """
    Capture network packets with an optional BPF filter.
    """

    captured_packets = []

    def packet_callback(packet):
        captured_packets.append(analyze_packet(packet))

    sniff(
        prn=packet_callback,
        count=packet_count,
        timeout=timeout,
        store=False,
        filter=packet_filter
    )

    return captured_packets


def get_protocol_statistics(packets):
    """
    Calculate the number of captured packets per protocol.
    """

    protocol_counts = Counter(
        packet["protocol"] for packet in packets
    )

    return dict(protocol_counts)
