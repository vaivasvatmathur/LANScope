
from collections import Counter, defaultdict


def analyze_connections(
    packets,
    repeated_threshold=5,
    port_scan_threshold=10
):
    """
    Analyse TCP packet behaviour and identify
    potentially unusual connection patterns.

    A connection attempt is identified by a SYN packet
    without the ACK flag.

    Returns:
        dict: TCP statistics, repeated attempts,
              multiple-port activity and reset counts.
    """

    # Validate packet collection.
    if not isinstance(packets, (list, tuple)):
        raise ValueError("Packets must be provided as a list or tuple.")

    # Validate repeated connection threshold.
    if (
        isinstance(repeated_threshold, bool)
        or not isinstance(repeated_threshold, int)
        or repeated_threshold < 1
    ):
        raise ValueError(
            "Repeated threshold must be a positive integer."
        )

    # Validate port scan threshold.
    if (
        isinstance(port_scan_threshold, bool)
        or not isinstance(port_scan_threshold, int)
        or port_scan_threshold < 1
    ):
        raise ValueError(
            "Port scan threshold must be a positive integer."
        )

    connection_attempts = Counter()
    source_destination_ports = defaultdict(set)
    reset_counts = Counter()

    tcp_packet_count = 0

    for packet in packets:

        # Ignore malformed packet records.
        if not isinstance(packet, dict):
            continue

        if packet.get("protocol") != "TCP":
            continue

        tcp_packet_count += 1

        source_ip = packet.get("source_ip")
        destination_ip = packet.get("destination_ip")
        destination_port = packet.get("destination_port")
        flags = str(packet.get("tcp_flags") or "")

        if not source_ip or not destination_ip:
            continue

        # Validate destination port.
        valid_port = (
            isinstance(destination_port, int)
            and not isinstance(destination_port, bool)
            and 1 <= destination_port <= 65535
        )

        # Identify initial TCP connection attempts.
        # SYN without ACK indicates connection initiation.
        if "S" in flags and "A" not in flags:

            connection_key = (
                source_ip,
                destination_ip,
                destination_port
            )

            connection_attempts[connection_key] += 1

            if valid_port:
                source_destination_ports[
                    (source_ip, destination_ip)
                ].add(destination_port)

        # Identify TCP reset packets.
        if "R" in flags:
            reset_counts[source_ip] += 1

    # Find repeated connection attempts.
    repeated_attempts = []

    for connection, count in connection_attempts.items():

        if count >= repeated_threshold:

            source, destination, port = connection

            repeated_attempts.append({
                "source_ip": source,
                "destination_ip": destination,
                "destination_port": port,
                "attempt_count": count
            })

    # Find sources attempting connections to many ports.
    multiple_port_activity = []

    for connection, ports in source_destination_ports.items():

        if len(ports) >= port_scan_threshold:

            source, destination = connection

            multiple_port_activity.append({
                "source_ip": source,
                "destination_ip": destination,
                "unique_destination_ports": len(ports),
                "ports": sorted(ports)
            })

    return {
        "total_tcp_packets": tcp_packet_count,
        "total_connection_attempts": sum(
            connection_attempts.values()
        ),
        "repeated_attempts": repeated_attempts,
        "multiple_port_activity": multiple_port_activity,
        "tcp_reset_counts": dict(reset_counts)
    }
