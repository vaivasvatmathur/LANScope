
from collections import Counter


def analyze_traffic(packets):
    """
    Analyse captured packets and generate
    network traffic statistics.

    Returns:
        dict: Total packets, protocol distribution,
              top source IPs, destination IPs
              and destination ports.
    """

    if not isinstance(packets, (list, tuple)):
        raise ValueError("Packets must be provided as a list or tuple.")

    protocol_counts = Counter()
    source_ip_counts = Counter()
    destination_ip_counts = Counter()
    destination_port_counts = Counter()

    valid_packet_count = 0

    for packet in packets:

        # Ignore malformed packet records.
        if not isinstance(packet, dict):
            continue

        valid_packet_count += 1

        # Protocol statistics.
        protocol = packet.get("protocol", "Other")

        if not isinstance(protocol, str) or not protocol.strip():
            protocol = "Other"

        protocol_counts[protocol] += 1

        # Source IP statistics.
        source_ip = packet.get("source_ip")

        if isinstance(source_ip, str) and source_ip.strip():
            source_ip_counts[source_ip] += 1

        # Destination IP statistics.
        destination_ip = packet.get("destination_ip")

        if isinstance(destination_ip, str) and destination_ip.strip():
            destination_ip_counts[destination_ip] += 1

        # Destination port statistics.
        destination_port = packet.get("destination_port")

        if (
            isinstance(destination_port, int)
            and not isinstance(destination_port, bool)
            and 1 <= destination_port <= 65535
        ):
            destination_port_counts[destination_port] += 1

    return {
        "total_packets": valid_packet_count,
        "protocol_distribution": dict(protocol_counts),
        "top_source_ips": dict(source_ip_counts.most_common(5)),
        "top_destination_ips": dict(destination_ip_counts.most_common(5)),
        "top_destination_ports": dict(destination_port_counts.most_common(5))
    }
