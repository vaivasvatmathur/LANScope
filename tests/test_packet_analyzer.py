
from modules.packet_analyzer import (
    capture_packets,
    get_protocol_statistics
)

print("Starting packet capture...")
print("Generate network activity while capturing.\n")

packets = capture_packets(
    packet_count=15,
    timeout=20
)

print("\nPacket Analysis Report")
print("=" * 60)

for index, packet in enumerate(packets, start=1):

    print(f"\nPacket {index}")
    print("-" * 40)

    for key, value in packet.items():
        print(f"{key}: {value}")

print("\nProtocol Statistics")
print("=" * 60)

statistics = get_protocol_statistics(packets)

for protocol, count in statistics.items():
    print(f"{protocol}: {count}")

print("\nTotal packets captured:", len(packets))
