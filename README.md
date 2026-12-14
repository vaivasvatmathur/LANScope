# LANScope

### A Network Monitoring and Troubleshooting Dashboard Built with Python

LANScope is a personal networking project I built to bring commonly used network monitoring and diagnostic tools together in one place.

While working on networking concepts, I wanted to go beyond theoretical learning and get a better understanding of how devices communicate, how network traffic behaves, and how connectivity issues can be investigated. That led me to build LANScope.

The application provides a dashboard where users can view information about their network, discover devices connected to their local network, test connectivity, inspect packets, analyse traffic, and run basic network diagnostics.

LANScope runs locally on the user's computer, so each person can monitor their own network instead of relying on a remotely hosted server.

## Screenshots

### Dashboard Overview

![LANScope Dashboard](screenshots/dashboard.png)

### Network Information

![Network Information](screenshots/network-information.png)

### Network Monitoring

![ICMP Monitor](screenshots/icmp-monitor.png)

![TCP Port Analyzer](screenshots/tcp-port-analyzer.png)

![Network Traffic Analysis](screenshots/network-traffic-analysis.png)

### Packet Analysis

![Network Packet Analysis](screenshots/network-packet-analysis.png)

![Network Packet Analysis - Details](screenshots/network-packet-analysis-1.png)

![Network Packet Analysis - Additional View](screenshots/network-packet-analysis-2.png)

### Network Diagnostics

![DNS Resolution Analysis](screenshots/dns-resolution-analysis.png)

![Network Performance](screenshots/network-performance.png)

### Security and Reports

![Network Security Checks](screenshots/network-security-checks.png)

![Traffic Logging Report](screenshots/traffic-logging-report.png)

## Features

- **Network Information:** View active network interfaces, IP addresses, MAC addresses, subnet masks, and connection details.
- **Device Discovery:** Find devices on the local network using ARP-based scanning.
- **ICMP Monitoring:** Check whether a device is reachable and measure its response time and packet loss.
- **TCP Analysis:** Test TCP port connectivity and measure connection response times.
- **UDP Analysis:** Send and inspect UDP messages and test communication between devices.
- **Packet Analysis:** Capture and examine network packets across supported protocols.
- **Traffic Monitoring:** View traffic statistics, including protocol distribution, source and destination IP addresses, and destination ports.
- **Connection Analysis:** Examine TCP connection attempts, repeated connection patterns, and connection resets.
- **Basic Security Checks:** Identify traffic involving selected commonly unencrypted service ports.
- **DNS Analysis:** Resolve domain names and measure resolution time.
- **Traceroute:** Examine the route taken by packets towards a destination.
- **Performance Monitoring:** Measure connectivity, packet loss, response times, and basic latency variation.
- **Traffic Reports:** Save captured packet information and traffic summaries as CSV and TXT files.

## Technology Stack

| Technology | How it is used |
|---|---|
| Python | Core application and networking logic |
| Streamlit | Dashboard and user interface |
| Scapy | Packet capture and analysis |
| psutil | Network interface information |
| Pandas | Processing and organising traffic data |
| Socket | TCP, UDP, and DNS operations |
| Subprocess | Running system-level network diagnostics |
| Git and GitHub | Version control and project hosting |

## Project Structure

The project is organised into separate modules, with each module handling a specific networking task. Tests are kept in their own directory to keep the root of the repository organised.

```text
LANScope/
│
├── .github/
│
├── modules/
│   ├── __init__.py
│   ├── network_info.py
│   ├── network_utils.py
│   ├── device_discovery.py
│   ├── icmp_monitor.py
│   ├── tcp_analyzer.py
│   ├── udp_analyzer.py
│   ├── udp_server.py
│   ├── packet_analyzer.py
│   ├── traffic_monitor.py
│   ├── connection_analyzer.py
│   ├── security_checks.py
│   ├── dns_analyzer.py
│   ├── traceroute_analyzer.py
│   ├── performance_monitor.py
│   └── traffic_logger.py
│
├── reports/
│   └── .gitkeep
│
├── tests/
│   ├── test_unit_lanscope.py
│   └── test_*.py
│
├── app.py
├── install.bat
├── run_lanscope.bat
├── requirements.txt
├── requirements-dev.txt
├── pytest.ini
├── .gitignore
└── README.md
```

### Main directories and files

- `app.py` – Main Streamlit application that brings the networking modules together.
- `modules/` – Contains the individual networking and diagnostic components.
- `tests/` – Contains automated unit tests and individual scripts used for manual testing.
- `reports/` – Stores generated traffic reports locally.
- `requirements.txt` – Dependencies needed to run the application.
- `requirements-dev.txt` – Additional dependencies for development and testing.
- `install.bat` – Windows installation script.
- `run_lanscope.bat` – Windows launcher.
- `pytest.ini` – Pytest configuration.

## Installation and Setup

LANScope runs locally on your computer. You don't need to deploy it to a cloud server or create an account to use the dashboard.

### Prerequisites

Before getting started, make sure you have:

- Python 3.12 or newer.
- Git installed on your computer (if cloning the repository).
- An active network connection for installing Python dependencies.

For packet capture and some network discovery features, additional system permissions or packet capture support may be required.

### 1. Clone the repository

Open a terminal and run:

```bash
git clone https://github.com/vaivasvatmathur/LANScope.git
cd LANScope
```

Alternatively, download the repository as a ZIP file from GitHub and extract it.

### 2. Install the dependencies

**Windows**

Double-click `install.bat` from the project folder.

Alternatively, run:

```powershell
.\install.bat
```

The installer creates a Python virtual environment and installs the dependencies listed in `requirements.txt`.

**Linux and macOS**

Create and activate a virtual environment:

```bash
python3 -m venv .venv
```

Activate it:

```bash
source .venv/bin/activate
```

Install the dependencies:

```bash
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

### 3. Start LANScope

**Windows**

Double-click `run_lanscope.bat`, or run:

```powershell
.\run_lanscope.bat
```

**Linux and macOS**

With the virtual environment activated, run:

```bash
python -m streamlit run app.py
```

Streamlit will start a local server and provide a URL, usually:

```text
http://localhost:8501
```

Open that address in your browser to access the dashboard.

To stop the application, press `Ctrl + C` in the terminal where it is running.

### 4. First-time usage

Once the dashboard opens:

1. Check the network information displayed for your active interface.
2. Run device discovery to look for devices on your local network.
3. Try the ICMP and TCP tools to check connectivity.
4. Explore packet analysis and traffic monitoring to inspect network activity.
5. Generate a traffic report to save the results for later review.

Some features may require additional permissions or system-level packet capture support.

## Network Permissions and Requirements

Some LANScope features interact directly with network interfaces and require additional system-level support.

### Packet Capture

LANScope uses Scapy for packet capture and analysis.

- **Windows:** Npcap may be required. Install it from the [official Npcap website](https://npcap.com/). Depending on the operation and system configuration, running the terminal with administrator privileges may also be necessary.
- **Linux:** Packet capture may require libpcap and elevated privileges or appropriate packet capture capabilities.
- **macOS:** Packet capture may require libpcap support and additional permissions.

If packet capture fails, check that the required packet capture library is installed and that LANScope has permission to access the selected network interface.

### Local Network Discovery

Device discovery uses ARP requests to identify devices on the local network.

A successful scan depends on:
- Selecting an active network interface.
- Having a valid IPv4 address and subnet configuration.
- Being connected to a network that allows local ARP communication.
- Having the necessary permissions and packet capture support.

Device discovery is intended for networks you own or have permission to inspect.

## Troubleshooting

Here are a few issues you might encounter while setting up or using LANScope.

| Issue | What to check |
|---|---|
| Python not found | Install Python and enable the option to add it to PATH. |
| Dependency installation fails | Check your internet connection and try installing again. |
| Dashboard does not start | Make sure the virtual environment exists and dependencies are installed. |
| No devices discovered | Check the selected interface, subnet, and local network connectivity. |
| Packet capture fails | Check Npcap/libpcap installation and required permissions. |
| No response from a TCP port | The destination may be unreachable or the port may be closed or filtered. |
| DNS lookup fails | Check your internet connection and DNS configuration. |
| Traceroute does not reach the destination | Some routers or firewalls may block or ignore traceroute probes. |

## Known Limitations

LANScope is intended for learning, basic network monitoring, and troubleshooting. It is not a replacement for professional network monitoring or security products.

A few things worth keeping in mind:

- Packet capture depends on operating system permissions and available capture drivers.
- Some networks restrict ARP discovery, ICMP traffic, or traceroute probes.
- TCP and UDP results depend on the destination, firewall rules, and network conditions.
- Security checks examine selected traffic patterns and service ports. They do not constitute a complete security audit or vulnerability assessment.
- Performance measurements can vary with network congestion and other environmental conditions.
- Linux and macOS compatibility has been reviewed in code but has not yet been confirmed through runtime testing.
- LANScope currently focuses on local, interactive use rather than centralised monitoring of multiple networks.

## Running Tests

LANScope includes automated unit tests for important parts of the application, including input validation, traffic analysis, device discovery, and report generation.

To run the tests, first install the development dependencies:

```bash
python -m pip install -r requirements-dev.txt
```

Then run:

```bash
python -m pytest -v
```

The current automated test suite contains 41 tests.

The project also includes individual test scripts used during manual feature testing.

## Development

LANScope is an ongoing personal project developed to strengthen my understanding of computer networking and Python-based application development.

The project has involved working with network interfaces, packet capture, socket programming, system-level networking commands, data processing, and dashboard development.

There is still room to improve the application, particularly in cross-platform testing, additional diagnostics, and usability.

## Contributing

Suggestions, bug reports, and improvements are welcome.

If you find an issue or have an idea for improving LANScope, feel free to open an issue in the GitHub repository.

For larger changes, it is helpful to discuss the proposed improvement before submitting a pull request.

## Author

**Vaivasvat Mathur**

- GitHub: [@vaivasvatmathur](https://github.com/vaivasvatmathur)

---

*Built as a hands-on project to explore networking concepts through practical implementation.*