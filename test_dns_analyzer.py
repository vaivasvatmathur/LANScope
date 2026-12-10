
from modules.dns_analyzer import analyze_dns


print("LANScope - DNS Resolution & Analysis")
print("=" * 45)

hostname = input("Enter domain name: ")

report = analyze_dns(hostname)

print("\nDNS ANALYSIS REPORT")
print("=" * 45)

print("Hostname:", report["hostname"])
print("Status:", report["status"])

if report["status"] == "Success":

    print("\nResolved IP Addresses:")

    for address in report["addresses"]:
        print(
            f"{address['ip_version']}: "
            f"{address['ip_address']}"
        )

    print(
        "\nDNS Resolution Time:",
        report["response_time_ms"],
        "ms"
    )

else:
    print("\nDNS Resolution Failed:")
    print(report["error"])

print("\nDNS Analysis Completed.")
