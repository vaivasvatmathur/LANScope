from modules.dns_analyzer import analyze_dns
from modules.traceroute_analyzer import analyze_route
from modules.performance_monitor import monitor_network_performance
from modules.packet_analyzer import (
    capture_packets,
    get_protocol_statistics
)
from modules.icmp_monitor import ping_device
from modules.traffic_logger import save_traffic_report
import streamlit as st
import pandas as pd
from modules.packet_analyzer import capture_packets
from modules.traffic_monitor import analyze_traffic
from modules.security_checks import analyze_security_basics
from modules.udp_analyzer import send_udp_message
from modules.network_info import get_network_interfaces
from modules.device_discovery import discover_devices
from modules.tcp_analyzer import (
    check_tcp_connection,
    analyze_common_ports,
    COMMON_TCP_PORTS
)


# --------------------------------------------------
# PAGE CONFIGURATION
# --------------------------------------------------

st.set_page_config(
    page_title="LANScope",
    page_icon="🌐",
    layout="wide"
)


# --------------------------------------------------
# CUSTOM STYLING
# --------------------------------------------------

st.markdown("""
<style>
    .main {
        background-color: #0e1117;
    }

    div[data-testid="stMetric"] {
        background-color: #1c2430;
        padding: 18px;
        border-radius: 10px;
    }

    .block-container {
        padding-top: 2rem;
    }
</style>
""", unsafe_allow_html=True)


# --------------------------------------------------
# HEADER
# --------------------------------------------------

st.title("🌐 LANScope")

st.caption(
    "Live LAN Monitoring, Diagnostics and Troubleshooting"
)

st.divider()


# --------------------------------------------------
# NETWORK INFORMATION
# --------------------------------------------------

st.header("Network Overview")

try:

    interfaces = get_network_interfaces()

    usable_interfaces = [
        interface for interface in interfaces
        if interface["status"] == "Active"
        and interface["ipv4"]
        and not interface["ipv4"].startswith("169.254.")
        and interface["ipv4"] != "127.0.0.1"
    ]

    if not usable_interfaces:
        st.warning("No active network interface found.")
        st.stop()

    interface_names = [
        interface["interface"]
        for interface in usable_interfaces
    ]

    selected_interface = st.selectbox(
        "Select Network Interface",
        interface_names
    )

    selected_info = next(
        interface for interface in usable_interfaces
        if interface["interface"] == selected_interface
    )

    # Network metrics

    col1, col2, col3 = st.columns(3)

    col1.metric(
        "Interface Status",
        selected_info["status"]
    )

    col2.metric(
        "IPv4 Address",
        selected_info["ipv4"]
    )

    col3.metric(
        "Link Speed",
        f"{selected_info['speed']} Mbps"
    )

    st.subheader("Interface Configuration")

    interface_table = pd.DataFrame([
        {
            "Parameter": "Interface",
            "Value": selected_info["interface"]
        },
        {
            "Parameter": "IPv4 Address",
            "Value": selected_info["ipv4"]
        },
        {
            "Parameter": "IPv6 Address",
            "Value": selected_info["ipv6"]
        },
        {
            "Parameter": "MAC Address",
            "Value": selected_info["mac"]
        },
        {
            "Parameter": "Subnet Mask",
            "Value": selected_info["subnet_mask"]
        }
    ])

    st.dataframe(
        interface_table,
        use_container_width=True,
        hide_index=True
    )

except Exception as error:

    st.error(f"Network information error: {error}")
    st.stop()


# --------------------------------------------------
# DEVICE DISCOVERY
# --------------------------------------------------

st.divider()

st.header("LAN Device Discovery")

st.write(
    "Discover devices connected to your local network "
    "using Address Resolution Protocol (ARP)."
)

if st.button("🔍 Scan Local Network", type="primary"):

    try:

        with st.spinner("Scanning your local network..."):

            devices = discover_devices(
                interface_name=selected_interface,
                timeout=3
            )

            st.session_state["devices"] = devices

        st.success("Network scan completed!")

    except Exception as error:

        st.error(f"Device discovery failed: {error}")


# --------------------------------------------------
# ICMP CONNECTIVITY MONITOR
# --------------------------------------------------

st.divider()

st.header("ICMP Connectivity Monitor")

st.write(
    "Test network reachability using ICMP Echo Requests."
)

target_ip = st.text_input(
    "Destination IPv4 Address",
    placeholder="Example: 192.168.1.1"
)

if st.button("Test Connectivity", type="primary"):

    if not target_ip.strip():

        st.warning("Please enter an IPv4 address.")

    else:

        try:

            with st.spinner("Testing connectivity..."):

                result = ping_device(target_ip.strip())

            if result["status"] == "Reachable":
                st.success("Destination is responding.")
            else:
                st.warning("No ICMP response received.")

            col1, col2, col3 = st.columns(3)

            col1.metric(
                "Status",
                result["status"]
            )

            col2.metric(
                "Packets Received",
                result["packets_received"]
            )

            col3.metric(
                "Packet Loss",
                f"{result['packet_loss']}%"
            )

            st.subheader("Connectivity Details")

            st.write(
                "Destination:", result["target_ip"]
            )

            st.write(
                "Packets Sent:", result["packets_sent"]
            )

            st.write(
                "Average Latency:",
                f"{result['average_latency_ms']} ms"
                if result["average_latency_ms"] is not None
                else "Unavailable"
            )

            with st.expander("View Raw Ping Output"):
                st.code(result["raw_output"])

        except Exception as error:

            st.error(f"Connectivity test failed: {error}")

# --------------------------------------------------
# DEVICE RESULTS
# --------------------------------------------------

if "devices" in st.session_state:

    devices = st.session_state["devices"]

    col1, col2 = st.columns(2)

    col1.metric(
        "Total Devices Discovered",
        len(devices)
    )

    col2.metric(
        "Network",
        str(
            __import__("ipaddress").ip_interface(
                f"{selected_info['ipv4']}/"
                f"{selected_info['subnet_mask']}"
            ).network
        )
    )

    st.subheader("Discovered Devices")

    if devices:

        device_df = pd.DataFrame(devices)

        device_df.columns = [
            "IP Address",
            "MAC Address",
            "Discovery Time"
        ]

        st.dataframe(
            device_df,
            use_container_width=True,
            hide_index=True
        )

        csv_data = device_df.to_csv(index=False)

        st.download_button(
            "Download Device Inventory",
            data=csv_data,
            file_name="lanscope_devices.csv",
            mime="text/csv"
        )

    else:

        st.warning(
            "No devices responded to ARP discovery."
        )

else:

    st.info(
        "Click 'Scan Local Network' to discover "
        "devices connected to your LAN."
    )




# ==========================================
# TCP COMMUNICATION & PORT ANALYZER
# ==========================================

st.divider()

st.header("TCP Communication & Port Analyzer")

st.write(
    "Test TCP connectivity and identify services "
    "running on selected ports."
)

tcp_option = st.radio(
    "Select Analysis Type",
    ["Single Port Test", "Multiple Port Test"],
    horizontal=True,
    key="tcp_option"
)

tcp_target = st.text_input(
    "Destination IPv4 Address",
    placeholder="192.168.1.88",
    key="tcp_target"
)

if tcp_option == "Single Port Test":

    tcp_port = st.number_input(
        "TCP Port Number",
        min_value=1,
        max_value=65535,
        value=8501,
        step=1,
        key="tcp_port"
    )

    if st.button("Test TCP Connection", key="tcp_single_test"):

        if not tcp_target.strip():
            st.warning("Please enter a destination IP address.")

        else:
            result = check_tcp_connection(
                tcp_target.strip(),
                int(tcp_port)
            )

            st.subheader("TCP Connectivity Result")

            col1, col2, col3 = st.columns(3)

            col1.metric("Port", result["port"])
            col2.metric("Status", result["status"])
            col3.metric(
                "Response Time",
                f"{result['response_time_ms']} ms"
                if result["response_time_ms"] is not None
                else "N/A"
            )

            st.info(result["message"])

elif tcp_option == "Multiple Port Test":

    if st.button("Analyze Common Ports", key="tcp_multi_test"):

        if not tcp_target.strip():
            st.warning("Please enter a destination IP address.")

        else:
            results = analyze_common_ports(tcp_target.strip())

            st.subheader("TCP Port Analysis Results")

            df_tcp = pd.DataFrame(results)

            st.dataframe(
                df_tcp,
                use_container_width=True,
                hide_index=True
            )

            open_ports = sum(
                1 for result in results
                if result["status"] == "Open"
            )

            col1, col2 = st.columns(2)

            col1.metric("Ports Tested", len(results))
            col2.metric("Open Ports", open_ports)

# ---------------- UDP COMMUNICATION ----------------

st.header("UDP Communication")

st.write(
    "Send a UDP message to a target IPv4 address "
    "and check whether a response is received."
)

udp_ip = st.text_input(
    "Destination IPv4 Address",
    value="127.0.0.1",
    key="udp_ip"
)

udp_port = st.number_input(
    "Destination Port",
    min_value=1,
    max_value=65535,
    value=9999,
    key="udp_port"
)

udp_message = st.text_input(
    "UDP Message",
    value="Hello LANScope",
    key="udp_message"
)

if st.button("Send UDP Message"):
    if not udp_message.strip():
        st.warning("Please enter a UDP message.")
    else:
        result = send_udp_message(
            udp_ip,
            int(udp_port),
            udp_message
        )

        st.subheader("UDP Communication Report")

        st.write("Status:", result["status"])
        st.write("Target IP:", result["target_ip"])
        st.write("Port:", result["port"])
        st.write("Sent Message:", result["sent_message"])
        st.write("Received Message:", result["received_message"])
        st.write("Response Time:", result["response_time_ms"])

        if result.get("message"):
            st.info(result["message"])


# ---------------- NETWORK PACKET ANALYSIS ----------------

st.header("Network Packet Analysis")

st.write(
    "Capture and analyse network packets to identify "
    "protocols, IP addresses, MAC addresses and port information."
)

st.warning(
    "Packet capture may require administrator privileges "
    "and Npcap on Windows."
)

# Capture configuration

packet_count = st.number_input(
    "Maximum Packets to Capture",
    min_value=1,
    max_value=500,
    value=20,
    step=5,
    key="packet_count"
)

capture_timeout = st.number_input(
    "Capture Timeout (seconds)",
    min_value=1,
    max_value=120,
    value=20,
    key="capture_timeout"
)

protocol_filter = st.selectbox(
    "Protocol Filter",
    [
        "All",
        "ICMP",
        "TCP",
        "UDP",
        "ARP",
        "IPv6"
    ],
    key="packet_protocol_filter"
)

# Capture button

if st.button("Start Packet Capture"):

    filter_map = {
        "All": None,
        "ICMP": "icmp",
        "TCP": "tcp",
        "UDP": "udp",
        "ARP": "arp",
        "IPv6": "ip6"
    }

    selected_filter = filter_map[protocol_filter]

    with st.spinner("Capturing network packets..."):

        try:
            captured_packets = capture_packets(
                packet_count=int(packet_count),
                timeout=int(capture_timeout),
                packet_filter=selected_filter
            )

            if captured_packets:

                st.success(
                    f"Successfully captured "
                    f"{len(captured_packets)} packets."
                )

                # Protocol Statistics

                statistics = get_protocol_statistics(
                    captured_packets
                )

                st.subheader("Protocol Statistics")

                metric_columns = st.columns(4)

                for index, (protocol, count) in enumerate(
                    statistics.items()
                ):
                    with metric_columns[index % 4]:
                        st.metric(protocol, count)

                # Packet Results

                st.subheader("Captured Packet Details")

                import pandas as pd

                packet_df = pd.DataFrame(captured_packets)

                st.dataframe(
                    packet_df,
                    use_container_width=True,
                    hide_index=True
                )

                # CSV Download

                csv_data = packet_df.to_csv(
                    index=False
                ).encode("utf-8")

                st.download_button(
                    label="Download Packet Report (CSV)",
                    data=csv_data,
                    file_name="LANScope_Packet_Report.csv",
                    mime="text/csv"
                )

            else:
                st.warning(
                    "No packets captured. Try increasing "
                    "the timeout or generating network activity."
                )

        except Exception as error:
            st.error(
                f"Packet capture failed: {error}"
            )


# ==========================================
# BASIC NETWORK SECURITY CHECKS
# ==========================================

st.divider()
st.header("Basic Network Security Checks")

st.write(
    "Analyse captured network packets to identify commonly "
    "unencrypted services, DNS traffic and ARP activity."
)

st.warning(
    "These checks provide basic network observations. "
    "They do not confirm vulnerabilities or malicious activity."
)

security_packet_count = st.number_input(
    "Number of packets to analyse",
    min_value=10,
    max_value=500,
    value=100,
    step=10,
    key="security_packet_count"
)

security_timeout = st.number_input(
    "Capture timeout (seconds)",
    min_value=5,
    max_value=120,
    value=30,
    key="security_timeout"
)

if st.button("Run Security Checks", key="run_security_checks"):

    with st.spinner("Capturing and analysing network packets..."):

        try:
            packets = capture_packets(
                packet_count=int(security_packet_count),
                timeout=int(security_timeout)
            )

            report = analyze_security_basics(packets)

            st.subheader("Security Analysis Results")

            col1, col2, col3 = st.columns(3)

            col1.metric(
                "Packets Analysed",
                report["total_packets"]
            )

            col2.metric(
                "DNS Packets",
                report["dns_packet_count"]
            )

            col3.metric(
                "ARP Packets",
                report["arp_packet_count"]
            )

            st.subheader("Monitored Service Activity")

            service_counts = report["unencrypted_service_activity"]
            service_sources = report["service_source_ips"]

            if service_counts:

                service_rows = []

                for service, count in service_counts.items():
                    service_rows.append({
                        "Service": service,
                        "Packet Count": count,
                        "Source IP Addresses": ", ".join(
                            service_sources.get(service, [])
                        )
                    })

                service_df = pd.DataFrame(service_rows)

                st.dataframe(
                    service_df,
                    use_container_width=True,
                    hide_index=True
                )

            else:
                st.success(
                    "No monitored unencrypted service traffic observed."
                )

            st.subheader("Security Observations")

            for observation in report["security_observations"]:
                st.write(f"- {observation}")

            st.success("Security analysis completed successfully.")

        except Exception as e:
            st.error(f"Security analysis failed: {e}")


# ==========================================
# TRAFFIC LOGGING AND REPORT GENERATION
# ==========================================

st.divider()
st.header("Traffic Logging & Reports")

st.write(
    "Capture network packets and generate downloadable "
    "CSV packet logs and TXT traffic summary reports."
)

report_packet_count = st.number_input(
    "Number of packets to capture",
    min_value=10,
    max_value=500,
    value=100,
    step=10,
    key="report_packet_count"
)

report_timeout = st.number_input(
    "Capture timeout (seconds)",
    min_value=5,
    max_value=120,
    value=30,
    key="report_timeout"
)

if st.button("Generate Traffic Report", key="generate_traffic_report"):

    with st.spinner("Capturing traffic and generating reports..."):

        try:
            packets = capture_packets(
                packet_count=int(report_packet_count),
                timeout=int(report_timeout)
            )

            traffic_report = analyze_traffic(packets)

            saved_files = save_traffic_report(
                packets,
                traffic_report
            )

            st.success("Traffic reports generated successfully!")

            st.metric("Packets Captured", len(packets))

            # CSV download
            with open(saved_files["csv_path"], "rb") as file:
                csv_data = file.read()

            st.download_button(
                label="Download Packet Log (CSV)",
                data=csv_data,
                file_name=saved_files["csv_path"].split("\\")[-1],
                mime="text/csv"
            )

            # TXT download
            with open(saved_files["txt_path"], "rb") as file:
                txt_data = file.read()

            st.download_button(
                label="Download Traffic Report (TXT)",
                data=txt_data,
                file_name=saved_files["txt_path"].split("\\")[-1],
                mime="text/plain"
            )

            st.info(
                f"Reports also saved in the reports directory.\n\n"
                f"CSV: {saved_files['csv_path']}\n\n"
                f"TXT: {saved_files['txt_path']}"
            )

        except Exception as e:
            st.error(f"Report generation failed: {e}")


# ==========================================
# DNS RESOLUTION & ANALYSIS
# ==========================================

st.divider()
st.header("DNS Resolution & Analysis")

st.write(
    "Resolve domain names into IPv4 and IPv6 addresses "
    "and measure DNS resolution time."
)

dns_hostname = st.text_input(
    "Enter Domain Name",
    placeholder="Example: google.com",
    key="dns_hostname"
)

if st.button("Resolve DNS", key="resolve_dns"):

    if not dns_hostname.strip():
        st.warning("Please enter a domain name.")

    else:
        with st.spinner("Resolving domain name..."):

            try:
                dns_result = analyze_dns(dns_hostname.strip())

                if dns_result["status"] == "Success":

                    st.success("DNS resolution successful!")

                    col1, col2 = st.columns(2)

                    col1.metric(
                        "Resolution Status",
                        dns_result["status"]
                    )

                    col2.metric(
                        "Response Time",
                        f"{dns_result['response_time_ms']} ms"
                    )

                    st.subheader("Resolved IP Addresses")

                    dns_df = pd.DataFrame(
                        dns_result["addresses"]
                    )

                    st.dataframe(
                        dns_df,
                        use_container_width=True,
                        hide_index=True
                    )

                    st.download_button(
                        "Download DNS Report (CSV)",
                        data=dns_df.to_csv(index=False).encode("utf-8"),
                        file_name="LANScope_DNS_Report.csv",
                        mime="text/csv"
                    )

                else:
                    st.error(
                        f"DNS resolution failed: {dns_result['error']}"
                    )

            except Exception as error:
                st.error(f"DNS analysis failed: {error}")


# ==========================================
# NETWORK ROUTE ANALYSIS (TRACEROUTE)
# ==========================================

st.divider()
st.header("Network Route Analysis (Traceroute)")

st.write(
    "Trace the network path between your computer and "
    "a destination using ICMP-based route analysis."
)

trace_destination = st.text_input(
    "Destination Domain or IPv4 Address",
    placeholder="Example: google.com",
    key="trace_destination"
)

trace_max_hops = st.number_input(
    "Maximum Hops",
    min_value=1,
    max_value=30,
    value=15,
    key="trace_max_hops"
)

trace_timeout = st.number_input(
    "Timeout per Hop (milliseconds)",
    min_value=100,
    max_value=5000,
    value=1000,
    step=100,
    key="trace_timeout"
)

if st.button("Start Traceroute", key="start_traceroute"):

    if not trace_destination.strip():
        st.warning("Please enter a destination.")

    else:
        with st.spinner("Tracing network route..."):

            try:
                route_result = analyze_route(
                    trace_destination.strip(),
                    max_hops=int(trace_max_hops),
                    timeout_ms=int(trace_timeout)
                )

                st.subheader("Traceroute Results")

                col1, col2 = st.columns(2)

                col1.metric(
                    "Route Status",
                    route_result["status"]
                )

                col2.metric(
                    "Total Hops",
                    len(route_result["hops"])
                )

                st.write(
                    "Destination:", route_result["destination"]
                )

                st.write(
                    "Destination Confirmed:",
                    "Yes" if route_result["trace_complete"] else "No"
                )

                if route_result["hops"]:

                    st.subheader("Route Details")

                    hop_rows = []

                    for hop in route_result["hops"]:

                        response_times = hop.get(
                            "response_times_ms", []
                        )

                        valid_times = [
                            value for value in response_times
                            if value is not None
                        ]

                        average_time = (
                            round(sum(valid_times) / len(valid_times), 2)
                            if valid_times else None
                        )

                        hop_rows.append({
                            "Hop Number": hop.get("hop_number"),
                            "IP Address": hop.get("ip_address"),
                            "Average Response Time (ms)": average_time
                        })

                    route_df = pd.DataFrame(hop_rows)

                    st.dataframe(
                        route_df,
                        use_container_width=True,
                        hide_index=True
                    )

                    st.download_button(
                        "Download Traceroute Report (CSV)",
                        data=route_df.to_csv(
                            index=False
                        ).encode("utf-8"),
                        file_name="LANScope_Traceroute_Report.csv",
                        mime="text/csv"
                    )

                else:
                    st.warning(
                        "No intermediate hops were identified."
                    )

                if route_result.get("error"):
                    st.error(route_result["error"])

                elif not route_result["trace_complete"]:
                    st.info(
                        "Some intermediate hops responded, but the "
                        "destination was not confirmed. Some routers "
                        "may not respond to traceroute probes."
                    )

            except Exception as error:
                st.error(f"Traceroute analysis failed: {error}")


# ==========================================
# NETWORK PERFORMANCE MONITORING
# ==========================================

st.divider()
st.header("Network Performance Monitoring")

st.write(
    "Measure network latency, packet loss, jitter "
    "and connectivity using ICMP Echo Requests."
)

performance_target = st.text_input(
    "Destination IPv4 Address",
    placeholder="Example: 8.8.8.8",
    key="performance_target"
)

performance_packets = st.number_input(
    "Number of Ping Requests",
    min_value=1,
    max_value=50,
    value=10,
    key="performance_packets"
)

performance_timeout = st.number_input(
    "Timeout per Request (milliseconds)",
    min_value=100,
    max_value=5000,
    value=1000,
    step=100,
    key="performance_timeout"
)

if st.button(
    "Run Performance Test",
    key="run_performance_test"
):

    if not performance_target.strip():
        st.warning("Please enter a destination IP address.")

    else:

        with st.spinner("Measuring network performance..."):

            try:
                performance_report = monitor_network_performance(
                    performance_target.strip(),
                    packet_count=int(performance_packets),
                    timeout_ms=int(performance_timeout)
                )

                if performance_report["status"] == "Connected":

                    st.success("Performance test completed!")

                    st.subheader("Performance Metrics")

                    col1, col2, col3 = st.columns(3)

                    col1.metric(
                        "Connectivity",
                        performance_report["status"]
                    )

                    col2.metric(
                        "Average Latency",
                        f"{performance_report['average_latency_ms']} ms"
                    )

                    col3.metric(
                        "Packet Loss",
                        f"{performance_report['packet_loss_percent']}%"
                    )

                    col1, col2, col3 = st.columns(3)

                    col1.metric(
                        "Minimum Latency",
                        f"{performance_report['minimum_latency_ms']} ms"
                    )

                    col2.metric(
                        "Maximum Latency",
                        f"{performance_report['maximum_latency_ms']} ms"
                    )

                    col3.metric(
                        "Jitter",
                        f"{performance_report['jitter_ms']} ms"
                    )

                    st.subheader("Packet Statistics")

                    packet_data = pd.DataFrame([
                        {
                            "Parameter": "Packets Sent",
                            "Value": performance_report["packets_sent"]
                        },
                        {
                            "Parameter": "Packets Received",
                            "Value": performance_report["packets_received"]
                        },
                        {
                            "Parameter": "Packets Lost",
                            "Value": performance_report["packets_lost"]
                        }
                    ])

                    st.dataframe(
                        packet_data,
                        use_container_width=True,
                        hide_index=True
                    )

                    report_df = pd.DataFrame([
                        {
                            "Metric": key,
                            "Value": value
                        }
                        for key, value in performance_report.items()
                    ])

                    st.download_button(
                        "Download Performance Report (CSV)",
                        data=report_df.to_csv(
                            index=False
                        ).encode("utf-8"),
                        file_name="LANScope_Performance_Report.csv",
                        mime="text/csv"
                    )

                elif performance_report["status"] == "Unreachable":

                    st.warning(
                        "Destination did not respond to the ping requests."
                    )

                    st.write(
                        "Packets Sent:",
                        performance_report["packets_sent"]
                    )

                    st.write(
                        "Packets Lost:",
                        performance_report["packets_lost"]
                    )

                    st.write(
                        "Packet Loss:",
                        f"{performance_report['packet_loss_percent']}%"
                    )

                else:
                    st.error(
                        performance_report.get(
                            "error",
                            "Performance monitoring failed."
                        )
                    )

            except Exception as error:
                st.error(
                    f"Performance monitoring failed: {error}"
                )

# --------------------------------------------------
# FOOTER
# --------------------------------------------------

st.divider()

st.caption(
    "LANScope | Week 1 Development | "
    "Networking and Software Engineering Project"
)
