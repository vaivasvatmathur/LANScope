
from modules.packet_analyzer import capture_packets
from modules.security_checks import analyze_security_basics

print("Starting basic network security checks...")
print("Generate normal network activity during capture.\n")

packets = capture_packets(
    packet_count=100,
    timeout=30
)

report = analyze_security_basics(packets)

print("\nBASIC NETWORK SECURITY CHECK REPORT")
print("=" * 55)

print("\nTotal Packets Analysed:")
print(report["total_packets"])

print("\nMonitored Service Activity:")

if report["unencrypted_service_activity"]:
    for service, count in report["unencrypted_service_activity"].items():
        print(f"\nService: {service}")
        print(f"Packet Count: {count}")

        source_ips = report["service_source_ips"].get(service, [])

        print("Source IP Addresses:")
        for ip in source_ips:
            print(f"  - {ip}")
else:
    print("No monitored unencrypted services observed.")

print("\nDNS Traffic:")
print(report["dns_packet_count"], "packets")

print("\nARP Activity:")
print(report["arp_packet_count"], "packets")

print("\nSECURITY OBSERVATIONS")
print("=" * 55)

for observation in report["security_observations"]:
    print("-", observation)

print("\nSecurity Check Completed.")
