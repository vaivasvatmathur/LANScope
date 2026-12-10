
import csv
import os
from datetime import datetime


def save_traffic_report(
    packets,
    traffic_report,
    output_dir="reports"
):
    """
    Save captured packet details as CSV and
    traffic statistics as a TXT report.
    """

    # Create reports directory if it doesn't exist.
    os.makedirs(output_dir, exist_ok=True)

    # Generate a unique timestamp for the reports.
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")

    csv_path = os.path.join(
        output_dir,
        f"packet_log_{timestamp}.csv"
    )

    txt_path = os.path.join(
        output_dir,
        f"traffic_report_{timestamp}.txt"
    )

    # Save packet details to CSV.
    if packets:
        fieldnames = list(
            dict.fromkeys(
                key
                for packet in packets
                for key in packet.keys()
            )
        )

        with open(
            csv_path,
            "w",
            newline="",
            encoding="utf-8"
        ) as csv_file:

            writer = csv.DictWriter(
                csv_file,
                fieldnames=fieldnames,
                extrasaction="ignore"
            )

            writer.writeheader()
            writer.writerows(packets)

    else:
        # Create an empty CSV with a message column.
        with open(
            csv_path,
            "w",
            newline="",
            encoding="utf-8"
        ) as csv_file:
            writer = csv.writer(csv_file)
            writer.writerow(["message"])
            writer.writerow(["No packets captured"])

    # Build the text summary.
    lines = [
        "LANScope - NETWORK TRAFFIC REPORT",
        "=" * 50,
        f"Generated At: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
        f"Total Packets: {traffic_report.get('total_packets', 0)}",
        "",
        "PROTOCOL DISTRIBUTION",
        "-" * 30
    ]

    for protocol, count in traffic_report.get(
        "protocol_distribution", {}
    ).items():
        lines.append(f"{protocol}: {count}")

    lines.extend([
        "",
        "TOP SOURCE IP ADDRESSES",
        "-" * 30
    ])

    for item in traffic_report.get("top_source_ips", []):
        lines.append(str(item))

    lines.extend([
        "",
        "TOP DESTINATION IP ADDRESSES",
        "-" * 30
    ])

    for item in traffic_report.get("top_destination_ips", []):
        lines.append(str(item))

    lines.extend([
        "",
        "TOP DESTINATION PORTS",
        "-" * 30
    ])

    for item in traffic_report.get("top_destination_ports", []):
        lines.append(str(item))

    lines.append("")
    lines.append("End of Report")

    with open(
        txt_path,
        "w",
        encoding="utf-8"
    ) as txt_file:
        txt_file.write("\n".join(lines))

    return {
        "csv_path": csv_path,
        "txt_path": txt_path
    }
