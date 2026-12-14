
from modules.packet_analyzer import capture_packets
from modules.traffic_monitor import analyze_traffic
from modules.traffic_logger import save_traffic_report

print("Starting traffic capture for report generation...")

packets = capture_packets(
    packet_count=100,
    timeout=30
)

print(f"\nCaptured {len(packets)} packets.")

traffic_report = analyze_traffic(packets)

saved_files = save_traffic_report(
    packets,
    traffic_report
)

print("\nTRAFFIC REPORT GENERATED")
print("=" * 45)

print("Packet CSV:", saved_files["csv_path"])
print("Summary TXT:", saved_files["txt_path"])

print("\nReport generation completed successfully.")
