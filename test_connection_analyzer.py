
from modules.packet_analyzer import capture_packets
from modules.connection_analyzer import analyze_connections

print("Starting TCP connection analysis...")
print("Generate network activity during capture.\n")

packets = capture_packets(
    packet_count=100,
    timeout=30,
    packet_filter="tcp"
)

report = analyze_connections(packets)

print("\nCONNECTION BEHAVIOUR ANALYSIS REPORT")
print("=" * 55)

print("\nTotal TCP Packets:", report["total_tcp_packets"])

print(
    "Total Initial Connection Attempts:",
    report["total_connection_attempts"]
)

print("\nRepeated Connection Attempts:")

if report["repeated_attempts"]:
    for item in report["repeated_attempts"]:
        print(item)
else:
    print("No repeated connection patterns detected.")

print("\nMultiple Destination Port Activity:")

if report["multiple_port_activity"]:
    for item in report["multiple_port_activity"]:
        print(item)
else:
    print("No multiple-port patterns detected.")

print("\nTCP Reset Counts:")

if report["tcp_reset_counts"]:
    for ip, count in report["tcp_reset_counts"].items():
        print(f"{ip}: {count} resets")
else:
    print("No TCP reset packets captured.")
