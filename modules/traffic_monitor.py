
from collections import Counter


def analyze_traffic(packets):
    """
    Analyse captured packets and generate
    network traffic statistics.
    """

    if not packets:
        return {
            "total_packets": 0,
            "protocol_distribution": {},
            "top_source_ips": {},
            "top_destination_ips": {},
            "top_destination_ports": {}
        }

    protocol_counts = Counter()
    source_ip_counts = Counter()
    destination_ip_counts = Counter()
    destination_port_counts = Counter()

    for packet in packets:

        # Protocol statistics
        protocol = packet.get("protocol", "Other")
        protocol_counts[protocol] += 1

        # Source IP statistics
        source_ip = packet.get("source_ip")

        if source_ip:
            source_ip_counts[source_ip] += 1

        # Destination IP statistics
        destination_ip = packet.get("destination_ip")

        if destination_ip:
            destination_ip_counts[destination_ip] += 1

        # Destination port statistics
        destination_port = packet.get("destination_port")

        if destination_port is not None:
            destination_port_counts[destination_port] += 1

    return {
        "total_packets": len(packets),
        "protocol_distribution": dict(protocol_counts),
        "top_source_ips": dict(source_ip_counts.most_common(5)),
        "top_destination_ips": dict(destination_ip_counts.most_common(5)),
        "top_destination_ports": dict(destination_port_counts.most_common(5))
    }
