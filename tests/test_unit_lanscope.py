import socket
import threading
import pytest
import tempfile
from unittest.mock import patch, Mock
from modules.network_info import get_network_interfaces
from modules.connection_analyzer import analyze_connections
from modules.tcp_analyzer import check_tcp_connection
from modules.udp_analyzer import send_udp_message
from modules.icmp_monitor import ping_device
from modules.dns_analyzer import analyze_dns
from modules.performance_monitor import monitor_network_performance
from modules.traceroute_analyzer import analyze_route
from modules.packet_analyzer import capture_packets
from modules.traffic_monitor import analyze_traffic
from modules.security_checks import analyze_security_basics
from modules.traffic_logger import save_traffic_report
from modules.device_discovery import (
    get_local_network,
    get_scapy_interface,
    discover_devices
)


# -----------------------------
# TCP VALIDATION
# -----------------------------

def test_tcp_rejects_invalid_ip():
    result = check_tcp_connection("invalid-ip", 80)
    assert result["status"] == "Error"


def test_tcp_rejects_invalid_port():
    result = check_tcp_connection("127.0.0.1", True)
    assert result["status"] == "Error"


# -----------------------------
# UDP VALIDATION
# -----------------------------

def test_udp_rejects_invalid_ip():
    result = send_udp_message("invalid-ip", 9999, "Test")
    assert result["status"] == "Error"


def test_udp_rejects_invalid_port():
    result = send_udp_message("127.0.0.1", True, "Test")
    assert result["status"] == "Error"


def test_udp_rejects_empty_message():
    result = send_udp_message("127.0.0.1", 9999, "")
    assert result["status"] == "Error"


# -----------------------------
# ICMP VALIDATION
# -----------------------------

def test_icmp_rejects_invalid_ip():
    with pytest.raises(ValueError):
        ping_device("invalid-ip")


def test_icmp_rejects_invalid_count():
    with pytest.raises(ValueError):
        ping_device("127.0.0.1", count=True)


# -----------------------------
# DNS VALIDATION
# -----------------------------

def test_dns_rejects_empty_hostname():
    result = analyze_dns("")
    assert result["status"] == "Failed"
    assert result["error"] == "Hostname cannot be empty."


def test_dns_rejects_invalid_hostname():
    result = analyze_dns("invalid hostname")
    assert result["status"] == "Failed"
    assert result["error"] == "Invalid hostname format."


# -----------------------------
# PERFORMANCE VALIDATION
# -----------------------------

def test_performance_rejects_invalid_destination():
    result = monitor_network_performance("invalid-ip")
    assert result["status"] == "Error"


def test_performance_rejects_invalid_packet_count():
    result = monitor_network_performance(
        "127.0.0.1",
        packet_count=True
    )
    assert result["status"] == "Error"

# -----------------------------
# TRACEROUTE VALIDATION
# -----------------------------

def test_traceroute_rejects_empty_destination():
    result = analyze_route("")
    assert result["status"] == "Failed"
    assert result["error"] == "Destination cannot be empty."



def test_traceroute_rejects_invalid_hop_count():
    result = analyze_route("127.0.0.1", max_hops=True)
    assert result["status"] == "Failed"
    assert "Maximum hops" in result["error"]


# -----------------------------
# PACKET CAPTURE VALIDATION
# -----------------------------

def test_packet_capture_rejects_invalid_count():
    with pytest.raises(ValueError):
        capture_packets(packet_count=True)


def test_packet_capture_rejects_invalid_timeout():
    with pytest.raises(ValueError):
        capture_packets(timeout=0)


def test_packet_capture_rejects_empty_filter():
    with pytest.raises(ValueError):
        capture_packets(packet_filter="")


# -----------------------------
# TRAFFIC ANALYSIS
# -----------------------------

def test_traffic_analysis_with_empty_data():
    report = analyze_traffic([])
    assert isinstance(report, dict)


def test_traffic_analysis_with_malformed_data():
    report = analyze_traffic([None, "invalid", {}])
    assert isinstance(report, dict)


# -----------------------------
# SECURITY ANALYSIS
# -----------------------------

def test_security_analysis_with_empty_data():
    report = analyze_security_basics([])
    assert isinstance(report, dict)


def test_security_analysis_with_malformed_data():
    report = analyze_security_basics([None, "invalid", {}])
    assert isinstance(report, dict)


# -----------------------------
# TRAFFIC REPORT GENERATION
# -----------------------------

def test_traffic_report_creates_files():
    traffic_report = analyze_traffic([])

    with tempfile.TemporaryDirectory() as temp_dir:
        result = save_traffic_report(
            [],
            traffic_report,
            output_dir=temp_dir
        )

        assert result is not None
        assert len(result) >= 2

def test_traffic_analysis_counts_protocols():
    packets = [
        {"protocol": "TCP"},
        {"protocol": "TCP"},
        {"protocol": "UDP"},
        {"protocol": "ICMP"}
    ]

    report = analyze_traffic(packets)

    assert report["total_packets"] == 4
    assert report["protocol_distribution"]["TCP"] == 2
    assert report["protocol_distribution"]["UDP"] == 1
    assert report["protocol_distribution"]["ICMP"] == 1


def test_traffic_analysis_counts_ips_and_ports():
    packets = [
        {
            "protocol": "TCP",
            "source_ip": "192.168.1.10",
            "destination_ip": "8.8.8.8",
            "destination_port": 443
        },
        {
            "protocol": "TCP",
            "source_ip": "192.168.1.10",
            "destination_ip": "8.8.8.8",
            "destination_port": 443
        },
        {
            "protocol": "UDP",
            "source_ip": "192.168.1.20",
            "destination_ip": "1.1.1.1",
            "destination_port": 53
        }
    ]

    report = analyze_traffic(packets)

    assert report["top_source_ips"]["192.168.1.10"] == 2
    assert report["top_destination_ips"]["8.8.8.8"] == 2
    assert report["top_destination_ports"][443] == 2
    assert report["top_destination_ports"][53] == 1

def test_security_analysis_detects_monitored_services():
    packets = [
        {
            "protocol": "TCP",
            "source_ip": "192.168.1.10",
            "source_port": 5000,
            "destination_port": 80
        },
        {
            "protocol": "TCP",
            "source_ip": "192.168.1.20",
            "source_port": 5001,
            "destination_port": 21
        },
        {
            "protocol": "TCP",
            "source_ip": "192.168.1.30",
            "source_port": 5002,
            "destination_port": 443
        }
    ]

    report = analyze_security_basics(packets)

    assert report["total_packets"] == 3
    assert report["unencrypted_service_activity"]["HTTP"] == 1
    assert report["unencrypted_service_activity"]["FTP"] == 1
    assert "HTTPS" not in report["unencrypted_service_activity"]


def test_security_analysis_detects_dns_and_arp():
    packets = [
        {
            "protocol": "UDP",
            "source_ip": "192.168.1.10",
            "source_port": 53000,
            "destination_port": 53
        },
        {
            "protocol": "ARP",
            "source_ip": "192.168.1.10"
        },
        {
            "protocol": "TCP",
            "source_ip": "192.168.1.20",
            "source_port": 53,
            "destination_port": 5000
        }
    ]

    report = analyze_security_basics(packets)

    assert report["dns_packet_count"] == 2
    assert report["arp_packet_count"] == 1


def test_security_analysis_tracks_service_source_ips():
    packets = [
        {
            "protocol": "TCP",
            "source_ip": "192.168.1.10",
            "source_port": 5000,
            "destination_port": 80
        },
        {
            "protocol": "TCP",
            "source_ip": "192.168.1.20",
            "source_port": 5001,
            "destination_port": 80
        }
    ]

    report = analyze_security_basics(packets)

    assert report["service_source_ips"]["HTTP"] == [
        "192.168.1.10",
        "192.168.1.20"
    ]

def test_traffic_logger_saves_correct_csv_data():
    import csv

    packets = [
        {
            "protocol": "TCP",
            "source_ip": "192.168.1.10",
            "destination_ip": "8.8.8.8",
            "destination_port": 443
        }
    ]

    traffic_report = analyze_traffic(packets)

    with tempfile.TemporaryDirectory() as temp_dir:
        result = save_traffic_report(
            packets,
            traffic_report,
            output_dir=temp_dir
        )

        with open(
            result["csv_path"],
            "r",
            encoding="utf-8",
            newline=""
        ) as file:
            rows = list(csv.DictReader(file))

        assert len(rows) == 1
        assert rows[0]["protocol"] == "TCP"
        assert rows[0]["source_ip"] == "192.168.1.10"
        assert rows[0]["destination_port"] == "443"


def test_traffic_logger_saves_correct_text_report():
    packets = [{"protocol": "UDP"}]
    traffic_report = analyze_traffic(packets)

    with tempfile.TemporaryDirectory() as temp_dir:
        result = save_traffic_report(
            packets,
            traffic_report,
            output_dir=temp_dir
        )

        with open(
            result["txt_path"],
            "r",
            encoding="utf-8"
        ) as file:
            content = file.read()

        assert "LANScope - NETWORK TRAFFIC REPORT" in content
        assert "Total Packets: 1" in content
        assert "UDP: 1" in content
        assert "End of Report" in content


def test_traffic_logger_handles_empty_packets():
    with tempfile.TemporaryDirectory() as temp_dir:
        result = save_traffic_report(
            [],
            analyze_traffic([]),
            output_dir=temp_dir
        )

        with open(
            result["csv_path"],
            "r",
            encoding="utf-8"
        ) as file:
            content = file.read()

        assert "No packets captured" in content

        with open(
            result["txt_path"],
            "r",
            encoding="utf-8"
        ) as file:
            report = file.read()

        assert "Total Packets: 0" in report

def test_tcp_detects_open_local_port():
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.bind(("127.0.0.1", 0))
    server.listen(1)

    try:
        port = server.getsockname()[1]
        result = check_tcp_connection("127.0.0.1", port)

        assert result["status"] == "Open"
        assert result["response_time_ms"] is not None
    finally:
        server.close()


def test_tcp_detects_closed_local_port():
    temporary_socket = socket.socket(
        socket.AF_INET,
        socket.SOCK_STREAM
    )
    temporary_socket.bind(("127.0.0.1", 0))
    port = temporary_socket.getsockname()[1]
    temporary_socket.close()

    result = check_tcp_connection(
        "127.0.0.1",
        port,
        timeout=1
    )

    assert result["status"] == "Closed or filtered"


def test_udp_successful_local_message_exchange():
    server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    server.bind(("127.0.0.1", 0))
    server.settimeout(3)

    port = server.getsockname()[1]

    def udp_responder():
        try:
            data, address = server.recvfrom(1024)
            server.sendto(b"Local test response", address)
        except socket.timeout:
            pass

    thread = threading.Thread(target=udp_responder)
    thread.start()

    try:
        result = send_udp_message(
            "127.0.0.1",
            port,
            "LANScope automated test",
            timeout=3
        )

        assert result["status"] == "Response received"
        assert result["received_message"] == "Local test response"
    finally:
        thread.join(timeout=4)
        server.close()

def test_connection_analyzer_detects_repeated_attempts():
    packets = [
        {
            "protocol": "TCP",
            "source_ip": "192.168.1.10",
            "destination_ip": "192.168.1.20",
            "destination_port": 80,
            "tcp_flags": "S"
        }
        for _ in range(6)
    ]

    result = analyze_connections(packets)

    assert result["total_tcp_packets"] == 6
    assert result["total_connection_attempts"] == 6
    assert len(result["repeated_attempts"]) == 1
    assert result["repeated_attempts"][0]["attempt_count"] == 6


def test_connection_analyzer_detects_multiple_ports():
    packets = [
        {
            "protocol": "TCP",
            "source_ip": "192.168.1.10",
            "destination_ip": "192.168.1.20",
            "destination_port": port,
            "tcp_flags": "S"
        }
        for port in range(20, 31)
    ]

    result = analyze_connections(packets)

    assert len(result["multiple_port_activity"]) == 1
    assert result["multiple_port_activity"][0]["unique_destination_ports"] == 11


def test_connection_analyzer_counts_tcp_resets():
    packets = [
        {
            "protocol": "TCP",
            "source_ip": "192.168.1.10",
            "destination_ip": "192.168.1.20",
            "destination_port": 443,
            "tcp_flags": "R"
        },
        {
            "protocol": "TCP",
            "source_ip": "192.168.1.10",
            "destination_ip": "192.168.1.20",
            "destination_port": 443,
            "tcp_flags": "R"
        }
    ]

    result = analyze_connections(packets)

    assert result["tcp_reset_counts"]["192.168.1.10"] == 2

def test_network_info_returns_expected_structure():
    result = get_network_interfaces()

    assert isinstance(result, list)

    expected_keys = {
        "interface",
        "status",
        "speed",
        "ipv4",
        "ipv6",
        "mac",
        "subnet_mask"
    }

    for interface in result:
        assert expected_keys.issubset(interface.keys())
        assert interface["status"] in ("Active", "Inactive")
        assert isinstance(interface["speed"], int)


def test_network_info_handles_missing_interface_stats():
    mock_addresses = {
        "TestInterface": []
    }

    with patch(
        "modules.network_info.psutil.net_if_addrs",
        return_value=mock_addresses
    ), patch(
        "modules.network_info.psutil.net_if_stats",
        return_value={}
    ):
        result = get_network_interfaces()

    assert len(result) == 1
    assert result[0]["interface"] == "TestInterface"
    assert result[0]["status"] == "Inactive"
    assert result[0]["speed"] == 0
    assert result[0]["ipv4"] is None

def test_device_discovery_rejects_empty_interface():
    with pytest.raises(ValueError):
        discover_devices("")


def test_device_discovery_rejects_inactive_interface():
    mock_interfaces = [{
        "interface": "TestInterface",
        "status": "Inactive",
        "ipv4": "192.168.1.10",
        "subnet_mask": "255.255.255.0"
    }]

    with patch(
        "modules.device_discovery.get_network_interfaces",
        return_value=mock_interfaces
    ):
        with pytest.raises(RuntimeError, match="inactive"):
            get_local_network("TestInterface")


def test_device_discovery_calculates_subnet():
    mock_interfaces = [{
        "interface": "TestInterface",
        "status": "Active",
        "ipv4": "192.168.10.25",
        "subnet_mask": "255.255.255.0"
    }]

    with patch(
        "modules.device_discovery.get_network_interfaces",
        return_value=mock_interfaces
    ):
        network, ipv4 = get_local_network("TestInterface")

    assert str(network) == "192.168.10.0/24"
    assert ipv4 == "192.168.10.25"


def test_device_discovery_rejects_unknown_scapy_interface():
    mock_interfaces = {}

    with patch(
        "modules.device_discovery.conf.ifaces"
    ) as mock_ifaces:
        mock_ifaces.values.return_value = []

        with pytest.raises(RuntimeError, match="Scapy interface not found"):
            get_scapy_interface("192.168.1.25")