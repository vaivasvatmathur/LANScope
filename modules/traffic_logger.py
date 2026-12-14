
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

    Returns:
        dict: Paths to the generated CSV and TXT files.
    """

    # Validate packet collection.
    if not isinstance(packets, (list, tuple)):
        raise ValueError(
            "Packets must be provided as a list or tuple."
        )

    # Validate traffic report.
    if not isinstance(traffic_report, dict):
        raise ValueError(
            "Traffic report must be a dictionary."
        )

    # Validate output directory.
    if not isinstance(output_dir, (str, os.PathLike)):
        raise ValueError(
            "Output directory must be a valid path."
        )

    if not os.fspath(output_dir).strip():
        raise ValueError("Output directory cannot be empty.")

    # Ignore malformed packet records.
    valid_packets = [
        packet for packet in packets
        if isinstance(packet, dict)
    ]

    # Create reports directory if it doesn't exist.
    os.makedirs(output_dir, exist_ok=True)

    if not os.path.isdir(output_dir):
        raise NotADirectoryError(
            "The specified output path is not a directory."
        )

    # Generate timestamp with microseconds to reduce
    # the possibility of filename collisions.
    timestamp = datetime.now().strftime(
        "%Y%m%d_%H%M%S_%f"
    )

    csv_path = os.path.join(
        output_dir,
        f"packet_log_{timestamp}.csv"
    )

    txt_path = os.path.join(
        output_dir,
        f"traffic_report_{timestamp}.txt"
    )

    # Save packet details to CSV.
    if valid_packets:

        fieldnames = list(
            dict.fromkeys(
                key
                for packet in valid_packets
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
            writer.writerows(valid_packets)

    else:
        with open(
            csv_path,
            "w",
            newline="",
            encoding="utf-8"
        ) as csv_file:

            writer = csv.writer(csv_file)
            writer.writerow(["message"])
            writer.writerow(["No packets captured"])

    # Helper to format top statistics.
    def format_statistics(data):

        if isinstance(data, dict):
            return [
                f"{key}: {value}"
                for key, value in data.items()
            ]

        if isinstance(data, (list, tuple)):
            return [str(item) for item in data]

        return []

    # Build text summary.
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
    ).items() if isinstance(
        traffic_report.get("protocol_distribution", {}), dict
    ) else []:
        lines.append(f"{protocol}: {count}")

    lines.extend([
        "",
        "TOP SOURCE IP ADDRESSES",
        "-" * 30
    ])

    lines.extend(
        format_statistics(
            traffic_report.get("top_source_ips", {})
        )
    )

    lines.extend([
        "",
        "TOP DESTINATION IP ADDRESSES",
        "-" * 30
    ])

    lines.extend(
        format_statistics(
            traffic_report.get("top_destination_ips", {})
        )
    )

    lines.extend([
        "",
        "TOP DESTINATION PORTS",
        "-" * 30
    ])

    lines.extend(
        format_statistics(
            traffic_report.get("top_destination_ports", {})
        )
    )

    lines.extend([
        "",
        "End of Report"
    ])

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
