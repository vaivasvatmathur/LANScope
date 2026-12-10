
from collections import defaultdict


UNENCRYPTED_SERVICES = {
    21: "FTP",
    23: "Telnet",
    80: "HTTP",
    110: "POP3",
    143: "IMAP"
}


def analyze_security_basics(packets):
    """
    Analyse captured packets for commonly unencrypted
    services, DNS traffic and ARP activity.

    Results are observations, not proof of vulnerabilities.
    """

    service_counts = defaultdict(int)
    service_sources = defaultdict(set)

    dns_packet_count = 0
    arp_packet_count = 0

    for packet in packets:
        protocol = packet.get("protocol")

        if protocol == "ARP":
            arp_packet_count += 1
            continue

        if protocol not in ("TCP", "UDP"):
            continue

        source_ip = packet.get("source_ip")
        source_port = packet.get("source_port")
        destination_port = packet.get("destination_port")

        ports = {source_port, destination_port}

        if 53 in ports:
            dns_packet_count += 1

        for port, service_name in UNENCRYPTED_SERVICES.items():
            if port in ports:
                service_counts[service_name] += 1

                if source_ip:
                    service_sources[service_name].add(source_ip)

    observations = []

    if service_counts:
        for service, count in service_counts.items():
            observations.append(
                f"{service} traffic observed: {count} packets. "
                "Check whether encryption is used."
            )
    else:
        observations.append(
            "No monitored unencrypted service traffic observed."
        )

    if dns_packet_count:
        observations.append(
            f"DNS traffic observed: {dns_packet_count} packets. "
            "Traditional DNS may be unencrypted."
        )

    if arp_packet_count:
        observations.append(
            f"ARP traffic observed: {arp_packet_count} packets. "
            "This is normal in local networks."
        )

    return {
        "total_packets": len(packets),
        "unencrypted_service_activity": dict(service_counts),
        "service_source_ips": {
            service: sorted(ips)
            for service, ips in service_sources.items()
        },
        "dns_packet_count": dns_packet_count,
        "arp_packet_count": arp_packet_count,
        "security_observations": observations
    }
