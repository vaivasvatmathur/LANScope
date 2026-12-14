
from modules.traceroute_analyzer import analyze_route


print("LANScope - Network Route Analysis")
print("=" * 45)

destination = input("Enter destination domain or IP: ")

report = analyze_route(
    destination,
    max_hops=15,
    timeout_ms=1000
)

print("\nTRACEROUTE REPORT")
print("=" * 45)

print("Destination:", report["destination"])
print("Status:", report["status"])

if report["hops"]:

    print("\nRoute Details:")

    for hop in report["hops"]:

        print(f"\nHop Number: {hop['hop_number']}")

        if hop["ip_addresses"]:
            print(
                "IP Address:",
                ", ".join(hop["ip_addresses"])
            )
        else:
            print("IP Address: Request Timed Out")

        if hop["average_time_ms"] is not None:
            print(
                "Average Response Time:",
                hop["average_time_ms"],
                "ms"
            )
        else:
            print("Average Response Time: N/A")

    print("\nTotal Hops:", len(report["hops"]))

    print("Route Completed:", report["trace_complete"])

else:
    print("\nTraceroute Error:")
    print(report["error"])

print("\nRoute Analysis Completed.")
