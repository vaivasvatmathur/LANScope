
from modules.performance_monitor import monitor_network_performance


destination = input("Enter destination IPv4/IPv6 address: ")

report = monitor_network_performance(
    destination,
    packet_count=10,
    timeout_ms=1000
)

print("\nNETWORK PERFORMANCE REPORT")
print("=" * 45)

for key, value in report.items():
    print(f"{key}: {value}")
