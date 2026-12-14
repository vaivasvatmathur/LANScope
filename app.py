import os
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
from modules.traffic_monitor import analyze_traffic
from modules.security_checks import analyze_security_basics
from modules.udp_analyzer import send_udp_message
from modules.network_info import get_network_interfaces
from modules.device_discovery import (
    discover_devices,
    get_scapy_interface
)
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
/* Professional typography */
@import url('https://fonts.googleapis.com/css2?family=Jost:ital,wght@0,100..900;1,100..900&family=Nunito+Sans:ital,opsz,wght@0,6..12,200..1000;1,6..12,200..1000&family=Plus+Jakarta+Sans:ital,wght@0,200..800;1,200..800&family=Roboto+Flex:opsz,wght,XOPQ,XTRA,YOPQ,YTDE,YTFI,YTLC,YTUC@8..144,100..1000,96,468,79,-203,738,514,712&family=Roboto+Slab:wght@100..900&display=swap');
@import url('https://fonts.googleapis.com/css2?family=Material+Symbols+Rounded:opsz,wght,FILL,GRAD@20..48,400,0,0');
/* Main dashboard font */
html, body, [class*="css"], .stApp {
    font-family: 'Roboto Flex', sans-serif !important;
}
/* Headings */
h1, h2, h3, h4 {
    font-family: 'Plus Jakarta Sans', sans-serif !important;
    font-weight: 700;
}
/* Body text */
p, label, span {
    font-family: 'Nunito Sans', sans-serif;
}
/* Buttons and input fields */
button, input, textarea, select {
    font-family: 'Nunito Sans', sans-serif !important;
}
/* Tables and metrics */
[data-testid="stMetric"],
[data-testid="stDataFrame"] {
    font-family: 'Nunito Sans', sans-serif !important;
}
/* Main application background */
.stApp {
    background-color: #0b1120;
}
/* Main content spacing */
.block-container {
    padding-top: 2rem;
    padding-bottom: 3rem;
    max-width: 1400px;
}
/* Main title */
h1 {
    color: #60a5fa !important;
    font-weight: 750 !important;
}
/* Section headings */
h2 {
    color: #e2e8f0 !important;
    font-weight: 650 !important;
    padding-bottom: 5px;
}
h3 {
    color: #93c5fd !important;
    font-weight: 600 !important;
}
/* Metric cards */
div[data-testid="stMetric"] {
    background-color: #172337;
    border: 1px solid #263852;
    padding: 18px;
    border-radius: 12px;
}
/* Metric labels */
div[data-testid="stMetricLabel"] {
    color: #94a3b8;
}
/* Metric values */
div[data-testid="stMetricValue"] {
    color: #60a5fa;
    font-weight: 700;
}
/* Buttons */
.stButton > button {
    border-radius: 8px;
    border: 1px solid #3b82f6;
    background-color: #1d4ed8;
    color: white;
    font-weight: 600;
    padding: 0.55rem 1rem;
    transition: 0.2s ease;
}
.stButton > button:hover {
    background-color: #2563eb;
    border-color: #60a5fa;
    color: white;
}
/* Input fields and dropdowns */
.stTextInput input,
.stNumberInput input {
    border-radius: 8px;
}
/* DataFrames */
div[data-testid="stDataFrame"] {
    border: 1px solid #263852;
    border-radius: 10px;
    overflow: hidden;
}
/* Sidebar */
section[data-testid="stSidebar"] {
    background-color: #111c2e;
}
/* Sidebar title */
section[data-testid="stSidebar"] h1 {
    color: #60a5fa !important;
}
/* Expanders */
div[data-testid="stExpander"] {
    border: 1px solid #263852;
    border-radius: 10px;
}
/* Divider */
hr {
    border-color: #263852;
}
/* Captions */
.stCaption {
    color: #94a3b8;
}
/* Success, warning and error messages */
div[data-testid="stAlert"] {
    border-radius: 10px;
    padding: 12px 16px;
    border-width: 1px;
}
/* Download buttons */
.stDownloadButton > button {
    border-radius: 8px;
    border: 1px solid #3b82f6;
    background-color: transparent;
    color: #60a5fa;
    font-weight: 600;
}
.stDownloadButton > button:hover {
    background-color: #1d4ed8;
    color: white;
    border-color: #60a5fa;
}
</style>
""", unsafe_allow_html=True)

# --------------------------------------------------
# REUSABLE SECTION HEADING
# --------------------------------------------------

def section_heading(icon, title, description=None, anchor=None):
    heading_id = f'id="{anchor}"' if anchor else ""
    description_html = ""
    if description:
        description_html = f"""
        <p style="
            color: #94a3b8;
            font-size: 14px;
            margin: 5px 0 0 38px;
        ">
            {description}
        </p>
        """
    st.markdown(
        f"""
        <div {heading_id} style="margin-top: 25px; margin-bottom: 18px;">
            <div style="display: flex; align-items: center; gap: 10px;">
                <span class="material-symbols-rounded"
                      style="font-size: 29px; color: #60a5fa;">
                    {icon}
                </span>
                <span style="
                    font-size: 25px;
                    font-weight: 700;
                    color: #e2e8f0;
                ">
                    {title}
                </span>
            </div>
            {description_html}
        </div>
        """,
        unsafe_allow_html=True
    )

# --------------------------------------------------
# HEADER
# --------------------------------------------------

st.markdown("""
<div style="display: flex; align-items: center; gap: 12px;">
    <span class="material-symbols-rounded"
          style="font-size: 38px; color: #60a5fa;">
        lan
    </span>
    <span style="font-size: 38px; font-weight: 800; color: #60a5fa;">
        LANScope
    </span>
</div>
""", unsafe_allow_html=True)
st.caption(
    "Network Intelligence | Monitoring | Diagnostics | Analysis"
)
st.markdown(
    "A unified dashboard for monitoring network activity, "
    "analysing communication protocols and troubleshooting "
    "connectivity."
)
st.divider()

# --------------------------------------------------
# SIDEBAR NAVIGATION
# --------------------------------------------------

st.sidebar.markdown("""
<div style="display: flex; align-items: center; gap: 10px;">
    <span class="material-symbols-rounded"
          style="font-size: 30px; color: #60a5fa;">
        lan
    </span>
    <span style="font-size: 25px; font-weight: 750; color: #60a5fa;">
        LANScope
    </span>
</div>
""", unsafe_allow_html=True)
st.sidebar.caption(
    "Network Monitoring & Diagnostics"
)
st.sidebar.divider()
st.sidebar.subheader("Navigation")
navigation_items = {
    "Dashboard Overview": ("dashboard", "dashboard-overview"),
    "Device Discovery": ("devices", "lan-device-discovery"),
    "ICMP Connectivity": ("network_ping", "icmp-connectivity-monitor"),
    "TCP Analyzer": ("cable", "tcp-communication-port-analyzer"),
    "UDP Communication": ("swap_horiz", "udp-communication"),
    "Packet Analysis": ("monitoring", "network-packet-analysis"),
    "Security Checks": ("shield", "basic-network-security-checks"),
    "Traffic Reports": ("analytics", "traffic-logging-reports"),
    "DNS Analysis": ("dns", "dns-resolution-analysis"),
    "Traceroute": ("route", "network-route-analysis-traceroute"),
    "Performance Monitoring": ("speed", "network-performance-monitoring")
}
for label, (icon, anchor) in navigation_items.items():
    st.sidebar.markdown(
        f"""
        <a href="#{anchor}" style="
            display: flex;
            align-items: center;
            gap: 10px;
            padding: 9px 8px;
            color: #cbd5e1;
            text-decoration: none;
            font-size: 14px;
            border-radius: 7px;
        ">
            <span class="material-symbols-rounded"
                  style="font-size: 20px; color: #60a5fa;">
                {icon}
            </span>
            <span>{label}</span>
        </a>
        """,
        unsafe_allow_html=True
    )
st.sidebar.divider()
st.sidebar.caption(
    "LANScope | Developed using Python & Streamlit"
)

# --------------------------------------------------
# NETWORK INFORMATION
# --------------------------------------------------

section_heading("dashboard", "Dashboard Overview", "A summary of your current network environment.", "dashboard-overview")
st.caption(
    "A quick summary of your current network environment."
)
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
    # Dashboard Summary Metrics
    discovered_device_count = len(
        st.session_state.get("devices", [])
    )
    col1, col2, col3, col4 = st.columns(4)
    col1.metric(
        "Connection Status",
        selected_info["status"]
    )
    col2.metric(
        "Local IPv4",
        selected_info["ipv4"]
    )
    col3.metric(
        "Link Speed",
        f"{selected_info['speed']} Mbps"
    )
    col4.metric(
        "LAN Devices Found",
        discovered_device_count
    )
    st.divider()
    st.subheader("Active Network Interface")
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
        width="stretch",
        hide_index=True
    )
except Exception as error:
    st.error(f"Network information error: {error}")
    st.stop()

# --------------------------------------------------
# DEVICE DISCOVERY
# --------------------------------------------------

st.divider()

section_heading("devices", "LAN Device Discovery", "Discover and inspect devices connected to your local network.", "lan-device-discovery")

st.write(
    "Discover devices connected to your local network "
    "using Address Resolution Protocol (ARP)."
)

if st.button("Scan Local Network", type="primary"):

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

section_heading("network_ping", "ICMP Connectivity Monitoring", "Test device reachability and measure packet loss and latency.", "icmp-connectivity-monitor")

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
            width="stretch",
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

section_heading("cable", "TCP Communication & Port Analyzer", "Test TCP connectivity and inspect common network ports.", "tcp-communication-port-analyzer")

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
                width="stretch",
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

section_heading("swap_horiz", "UDP Communication", "Test connectionless communication using UDP datagrams.", "udp-communication")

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

section_heading("monitoring", "Network Packet Analysis", "Capture and analyse network packets and protocol activity.", "network-packet-analysis")

st.write(
    "Capture and analyse network packets to identify "
    "protocols, IP addresses, MAC addresses and port information."
)

st.warning(
"Packet capture may require administrator/root privileges and a supported packet capture driver (Npcap on Windows, libpcap on Linux/macOS)."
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
                packet_filter=selected_filter,
                interface=get_scapy_interface(selected_info["ipv4"])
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
                # Traffic Analysis

                traffic_report = analyze_traffic(captured_packets)

                st.subheader("Protocol Statistics")

                metric_columns = st.columns(4)

                for index, (protocol, count) in enumerate(
                    statistics.items()
                ):
                    with metric_columns[index % 4]:
                        st.metric(protocol, count)
                # --------------------------------------------------
                # VISUAL TRAFFIC ANALYTICS
                # --------------------------------------------------
                st.divider()
                st.subheader("Network Traffic Analytics")
                st.metric(
                    "Total Packets Analysed",
                    traffic_report["total_packets"]
                )

                # 1. Protocol Distribution

                st.markdown("#### Protocol Distribution")
                protocol_df = pd.DataFrame(
                    list(traffic_report["protocol_distribution"].items()),
                    columns=["Protocol", "Packet Count"]
                )
                if not protocol_df.empty:
                    st.bar_chart(
                        protocol_df.set_index("Protocol"),
                        width="stretch"
                    )

                # 2. Top Source IP Addresses

                st.markdown("#### Top Source IP Addresses")
                source_df = pd.DataFrame(
                    list(traffic_report["top_source_ips"].items()),
                    columns=["Source IP", "Packet Count"]
                )
                if not source_df.empty:
                    st.bar_chart(
                        source_df.set_index("Source IP"),
                        width="stretch"
                    )

                # 3. Top Destination IP Addresses

                st.markdown("#### Top Destination IP Addresses")
                destination_df = pd.DataFrame(
                    list(traffic_report["top_destination_ips"].items()),
                    columns=["Destination IP", "Packet Count"]
                )
                if not destination_df.empty:
                    st.bar_chart(
                        destination_df.set_index("Destination IP"),
                        width="stretch"
                    )

                # 4. Top Destination Ports

                st.markdown("#### Top Destination Ports")
                port_df = pd.DataFrame(
                    list(traffic_report["top_destination_ports"].items()),
                    columns=["Destination Port", "Packet Count"]
                )
                if not port_df.empty:
                    st.bar_chart(
                        port_df.set_index("Destination Port"),
                        width="stretch"
                    )

                # --------------------------------------------------
                # PACKET RESULTS
                # --------------------------------------------------

                st.subheader("Captured Packet Details")
                packet_df = pd.DataFrame(captured_packets)
                st.dataframe(
                    packet_df,
                    width="stretch",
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
section_heading("shield", "Basic Network Security Checks", "Observe selected network activity and basic security indicators.", "basic-network-security-checks")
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
                timeout=int(security_timeout),
                interface=get_scapy_interface(selected_info["ipv4"])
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
                    width="stretch",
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
section_heading("analytics", "Traffic Logging & Reports", "Generate and export captured network traffic reports.", "traffic-logging-reports")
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
                timeout=int(report_timeout),
                interface=get_scapy_interface(selected_info["ipv4"])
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
                file_name=os.path.basename(saved_files["csv_path"]),
                mime="text/csv"
            )
            # TXT download
            with open(saved_files["txt_path"], "rb") as file:
                txt_data = file.read()
            st.download_button(
                label="Download Traffic Report (TXT)",
                data=txt_data,
                file_name=os.path.basename(saved_files["txt_path"]),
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
section_heading("dns", "DNS Resolution & Analysis", "Resolve hostnames and inspect returned IP addresses.", "dns-resolution-analysis")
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
                        width="stretch",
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
section_heading("route", "Network Route Analysis (Traceroute)", "Inspect the network hops between your device and a destination.", "network-route-analysis-traceroute")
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
                            "IP Address": ", ".join(hop.get("ip_addresses", [])) or "No response",
                            "Average Response Time (ms)": average_time
                        })
                    route_df = pd.DataFrame(hop_rows)
                    st.dataframe(
                        route_df,
                        width="stretch",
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
section_heading("speed", "Network Performance Monitoring", "Measure connectivity, latency, packet loss and jitter.", "network-performance-monitoring")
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
                        width="stretch",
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
    "LANScope | Network Monitoring, Diagnostics & Analysis | "
    "Built with Python and Streamlit | 2026"
)