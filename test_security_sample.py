
from modules.security_checks import analyze_security_basics

# Simulated packets for testing the analysis logic.
sample_packets = [
    {
        "protocol": "TCP",
        "source_ip": "192.168.1.88",
        "destination_ip": "192.168.1.10",
        "source_port": 52000,
        "destination_port": 80
    },
    {
        "protocol": "TCP",
        "source_ip": "192.168.1.88",
        "destination_ip": "192.168.1.10",
        "source_port": 52001,
        "destination_port": 21
    },
    {
        "protocol": "UDP",
        "source_ip": "192.168.1.88",
        "destination_ip": "192.168.1.1",
        "source_port": 53000,
        "destination_port": 53
    },
    {
        "protocol": "ARP"
    }
]

report = analyze_security_basics(sample_packets)

print("\nSAMPLE SECURITY ANALYSIS")
print("=" * 45)

print("Total Packets:", report["total_packets"])
print("Service Activity:", report["unencrypted_service_activity"])
print("Source IPs:", report["service_source_ips"])
print("DNS Packets:", report["dns_packet_count"])
print("ARP Packets:", report["arp_packet_count"])

print("\nObservations:")
for item in report["security_observations"]:
    print("-", item)
