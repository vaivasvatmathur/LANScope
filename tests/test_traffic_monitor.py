
from modules.packet_analyzer import capture_packets
from modules.traffic_monitor import analyze_traffic

print("Starting network traffic monitoring...")
print("Generate network activity during capture.\n")

packets = capture_packets(
    packet_count=30,
    timeout=30
)

report = analyze_traffic(packets)

print("\nNETWORK TRAFFIC ANALYSIS REPORT")
print("=" * 50)

print("\nTotal Packets:", report["total_packets"])

print("\nProtocol Distribution:")
for protocol, count in report["protocol_distribution"].items():
    print(f"{protocol}: {count}")

print("\nTop Source IP Addresses:")
for ip, count in report["top_source_ips"].items():
    print(f"{ip}: {count} packets")

print("\nTop Destination IP Addresses:")
for ip, count in report["top_destination_ips"].items():
    print(f"{ip}: {count} packets")

print("\nTop Destination Ports:")
for port, count in report["top_destination_ports"].items():
    print(f"Port {port}: {count} packets")
