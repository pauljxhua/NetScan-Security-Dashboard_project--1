
from io import BytesIO
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4, landscape
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
)
from xml.sax.saxutils import escape
import json
from pathlib import Path
import streamlit as st
import pandas as pd
import socket
import errno
import ipaddress
import subprocess
import csv
import io

from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime


# ---------------- PAGE CONFIGURATION ----------------

st.set_page_config(
    page_title="NetScan Security Dashboard",
    page_icon="🔐",
    layout="wide"
)

st.title("🔐 NetScan")
st.caption("NETWORK SECURITY & MONITORING TOOL")


# ---------------- PORT SCANNER ----------------

services = {
    21: "FTP", 22: "SSH", 23: "Telnet",
    25: "SMTP", 53: "DNS", 80: "HTTP",
    110: "POP3", 143: "IMAP", 443: "HTTPS",
    445: "SMB", 3306: "MySQL", 3389: "RDP",
    5432: "PostgreSQL", 8080: "HTTP Alternative",
    8443: "HTTPS Alternative"
}


def scan_port(target, port, timeout_value=2.0):

    service = services.get(port, "Unknown")
    banner = "Not available"

    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout_value)

            result = sock.connect_ex((target, port))

            if result != 0:

                timeout_codes = {
                    getattr(errno, "ETIMEDOUT", -1),
                    10060
                }

                if result in timeout_codes:
                    status = "TIMEOUT"
                    message = "Connection timed out"
                else:
                    status = "CLOSED/FILTERED"
                    message = "Connection refused or filtered"

                return {
                    "Port": port,
                    "Service": service,
                    "Status": status,
                    "Banner": message
                }

            if port in (80, 8080):
                try:
                    sock.sendall(
                        b"HEAD / HTTP/1.0\r\nHost: localhost\r\n\r\n"
                    )
                    response = sock.recv(1024)
                    banner = response.decode(
                        "utf-8", errors="replace"
                    ).splitlines()[0][:150]
                except (OSError, IndexError):
                    banner = "No banner received"

            else:
                try:
                    response = sock.recv(1024)
                    if response:
                        banner = response.decode(
                            "utf-8", errors="replace"
                        ).strip().splitlines()[0][:150]
                except OSError:
                    banner = "No banner received"

        return {
            "Port": port,
            "Service": service,
            "Status": "OPEN",
            "Banner": banner
        }

    except socket.timeout:
        return {
            "Port": port,
            "Service": service,
            "Status": "TIMEOUT",
            "Banner": "Connection timed out"
        }

    except OSError as error:
        return {
            "Port": port,
            "Service": service,
            "Status": "ERROR",
            "Banner": str(error)
        }


# ---------------- HOST DISCOVERY ----------------

def check_host(ip):

    try:
        result = subprocess.run(
            ["ping", "-n", "1", "-w", "1000", str(ip)],
            capture_output=True,
            text=True,
            timeout=3
        )

        status = (
            "ACTIVE"
            if result.returncode == 0
            else "NO RESPONSE"
        )

        try:
            hostname = socket.gethostbyaddr(str(ip))[0]
        except socket.herror:
            hostname = "Unknown"

        return {
            "IP Address": str(ip),
            "Hostname": hostname,
            "Status": status
        }

    except (OSError, subprocess.TimeoutExpired):
        return {
            "IP Address": str(ip),
            "Hostname": "Unknown",
            "Status": "ERROR"
        }


def discover_network(network_address):

    network = ipaddress.IPv4Network(
        network_address,
        strict=False
    )

    if not (network.is_private or network.is_loopback):
        raise ValueError(
            "Only private or localhost networks are allowed."
        )

    if network.num_addresses > 256:
        raise ValueError(
            "Maximum network size is 256 addresses."
        )

    hosts = list(network.hosts())

    if network.num_addresses == 1:
        hosts = [network.network_address]

    results = []

    with ThreadPoolExecutor(max_workers=20) as executor:

        futures = [
            executor.submit(check_host, host)
            for host in hosts
        ]

        for future in as_completed(futures):
            results.append(future.result())

    results.sort(
        key=lambda item: ipaddress.IPv4Address(item["IP Address"])
    )

    return results


# ---------------- SCAN HISTORY ----------------

def save_scan_history(scan_type, target, details, results=None):

    project_folder = Path(__file__).resolve().parent

    reports_folder = project_folder / "reports"
    reports_folder.mkdir(exist_ok=True)

    history_file = reports_folder / "scan_history.json"

    history = []

    if history_file.exists():
        try:
            with open(history_file, "r", encoding="utf-8") as file:
                history = json.load(file)

            if not isinstance(history, list):
                history = []

        except (json.JSONDecodeError, OSError):
            history = []

    new_record = {
    "Date": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
    "Scan Type": scan_type,
    "Target": target,
    "Details": details,
    "Results": results if results is not None else []
}

    history.append(new_record)

    with open(history_file, "w", encoding="utf-8") as file:
        json.dump(history, file, indent=4)

    return history


# ---------------- PDF REPORT GENERATOR ----------------

def generate_pdf_report(target, results):

    buffer = BytesIO()

    document = SimpleDocTemplate(
        buffer,
        pagesize=landscape(A4)
    )

    styles = getSampleStyleSheet()
    content = []

    content.append(
        Paragraph(
            "NetScan - Network Security Scan Report",
            styles["Title"]
        )
    )

    content.append(Spacer(1, 15))

    content.append(
        Paragraph(
            f"Target IP Address: {escape(str(target))}",
            styles["Normal"]
        )
    )

    content.append(
        Paragraph(
            f"Report Generated: "
            f"{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
            styles["Normal"]
        )
    )

    content.append(Spacer(1, 20))

    table_data = [
        ["Port", "Service", "Status", "Banner"]
    ]

    for item in results:
        table_data.append([
            str(item.get("Port", "")),
            str(item.get("Service", "")),
            str(item.get("Status", "")),
            Paragraph(
                escape(str(item.get("Banner", "N/A"))),
                styles["BodyText"]
            )
        ])

    table = Table(
        table_data,
        colWidths=[60, 110, 90, 440],
        repeatRows=1
    )

    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.darkblue),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("ALIGN", (0, 0), (-1, -1), "CENTER"),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("PADDING", (0, 0), (-1, -1), 7),
    ]))

    content.append(table)

    document.build(content)

    buffer.seek(0)

    return buffer.getvalue()


# ---------------- SECURITY RISK CLASSIFICATION ----------------

def classify_port_risk(port, status):

    if status != "OPEN":
        return "N/A", "Port is not reported as open."

    high_risk_ports = {
        21: "FTP may transmit credentials without encryption.",
        23: "Telnet is unencrypted and should generally be avoided.",
        445: "SMB should not be unnecessarily exposed.",
        3389: "RDP exposure requires strong access controls.",
        3306: "MySQL should not be publicly exposed.",
        5432: "PostgreSQL should not be publicly exposed.",
        1433: "Microsoft SQL Server needs restricted access.",
        6379: "Redis should be protected from unauthorized access.",
        27017: "MongoDB should have restricted network access."
    }

    medium_risk_ports = {
        22: "Review SSH authentication and access restrictions.",
        25: "Review mail server configuration.",
        80: "HTTP traffic is unencrypted; consider HTTPS.",
        8080: "Review the web service and its access controls."
    }

    low_risk_ports = {
        53: "Review DNS configuration and access controls.",
        443: "HTTPS is encrypted; verify certificate and configuration."
    }

    if port in high_risk_ports:
        return "High", high_risk_ports[port]

    elif port in medium_risk_ports:
        return "Medium", medium_risk_ports[port]

    elif port in low_risk_ports:
        return "Low", low_risk_ports[port]

    else:
        return "Medium", "Identify the service and review its exposure."

# ---------------- DASHBOARD OVERVIEW ----------------

st.title("🔐 NetScan Security Dashboard")
st.caption(
    "Network scanning, host discovery, and security monitoring "
    "in one dashboard."
)

st.divider()

st.markdown(
    "### Network Monitoring & Security Analysis"
)

st.caption(
    "Monitor network activity, identify open ports "
    "and review security risks."
)

st.divider()


# ---------------- DASHBOARD TABS ----------------
st.success("🟢 NetScan Dashboard is Active")

st.subheader("📊 Dashboard Overview")

total_scans = 0

history_file = Path("reports/scan_history.json")

if history_file.exists():
    try:
        with open(history_file, "r", encoding="utf-8") as file:
            dashboard_history = json.load(file)

        if isinstance(dashboard_history, list):
            total_scans = len(dashboard_history)

    except (json.JSONDecodeError, OSError):
        total_scans = 0

st.metric("📋 Total Saved Scans", total_scans)

overview_col1, overview_col2, overview_col3 = st.columns(3)

overview_col1.info("🔍 Port Scanner\n\nCheck open and closed ports.")
overview_col2.info("🌐 Host Discovery\n\nDiscover active network devices.")
overview_col3.info("📜 Scan History\n\nReview previous scan results.")
port_tab, host_tab, history_tab = st.tabs([
    "🔍 Port Scanner",
    "🌐 Host Discovery",
    "📜 Scan History"
])


# =====================================================
#                   PORT SCANNER TAB
# =====================================================

with port_tab:

    st.subheader("Port Scanner")

    target = st.text_input(
        "Target IPv4 address",
        value="127.0.0.1",
        key="port_target"
    )

    col1, col2 = st.columns(2)

    with col1:
        start_port = st.number_input(
            "Starting port",
            1, 65535, 1,
            key="start_port"
        )

    with col2:
        end_port = st.number_input(
            "Ending port",
            1, 65535, 100,
            key="end_port"
        )

    timeout_value = st.slider(
        "⏱️ Connection Timeout (seconds)",
        min_value=0.5,
        max_value=5.0,
        value=2.0,
        step=0.5
    )

    max_workers = st.slider(
        "⚙️ Scanning Threads",
        min_value=5,
        max_value=100,
        value=20,
        step=5
    )

    if st.button("🚀 Start Port Scan"):

        try:
            ip = ipaddress.IPv4Address(target.strip())

            if not (ip.is_private or ip.is_loopback):
                st.error(
                    "Only private or localhost IPs are allowed."
                )
                st.stop()

            if start_port > end_port:
                st.error("Invalid port range.")
                st.stop()

            total = int(end_port - start_port + 1)

            if total > 1000:
                st.error("Maximum 1000 ports per scan.")
                st.stop()

            results = []
            progress = st.progress(0)
            status_text = st.empty()

            with ThreadPoolExecutor(
                max_workers=max_workers
            ) as executor:

                futures = [
                    executor.submit(
                        scan_port,
                        str(ip),
                        port,
                        timeout_value
                    )
                    for port in range(
                        int(start_port),
                        int(end_port) + 1
                    )
                ]

                for count, future in enumerate(
                    as_completed(futures), 1
                ):
                    results.append(future.result())
                    progress.progress(count / total)
                    status_text.write(
                        f"Scanned {count}/{total} ports"
                    )

            results.sort(key=lambda item: item["Port"])

            for item in results:

                risk, recommendation = classify_port_risk(
                    int(item["Port"]),
                    item["Status"]
                )

                item["Risk Level"] = risk
                item["Recommendation"] = recommendation

            st.session_state["port_results"] = results
            st.session_state["scan_target"] = str(ip)

            open_count = sum(
                1 for item in results
                if item["Status"] == "OPEN"
            )

            save_scan_history(
                "Port Scan",
                str(ip),
                f"{len(results)} ports checked; {open_count} open",
                results=results
        )

            status_text.success("Port scan completed!")

        except ValueError:
            st.error("Enter a valid IPv4 address.")

    if "port_results" in st.session_state:

        results = st.session_state["port_results"]

        opened = [
            item for item in results
            if item["Status"] == "OPEN"
        ]

        st.divider()

        col1, col2 = st.columns(2)

        col1.metric("Total Ports", len(results))
        col2.metric("Open Ports", len(opened))

        # ---------------- SCAN STATUS SUMMARY ----------------

        st.subheader("📋 Scan Status Summary")

        status_counts = {
            "OPEN": 0,
            "CLOSED/FILTERED": 0,
            "TIMEOUT": 0,
            "ERROR": 0
        }

        for item in results:
            status = str(item.get("Status", "")).upper()

            if status in status_counts:
                status_counts[status] += 1

        status_col1, status_col2, status_col3, status_col4 = st.columns(4)

        status_col1.metric("🟢 Open", status_counts["OPEN"])

        status_col2.metric(
            "⚪ Closed / Filtered",
            status_counts["CLOSED/FILTERED"]
        )

        status_col3.metric(
            "🟠 Timeout",
            status_counts["TIMEOUT"]
        )

        status_col4.metric(
            "🔴 Errors",
            status_counts["ERROR"]
        )

        st.subheader("Open Ports")
        st.dataframe(opened, use_container_width=True)

        high_risk_count = sum(
            1 for item in results
            if item.get("Risk Level") == "High"
        )

        medium_risk_count = sum(
            1 for item in results
            if item.get("Risk Level") == "Medium"
        )

        low_risk_count = sum(
            1 for item in results
            if item.get("Risk Level") == "Low"
        )

        st.subheader("🛡️ Security Risk Summary")

        risk_col1, risk_col2, risk_col3 = st.columns(3)

        risk_col1.metric("🔴 High Risk", high_risk_count)
        risk_col2.metric("🟠 Medium Risk", medium_risk_count)
        risk_col3.metric("🟢 Low Risk", low_risk_count)

        if high_risk_count > 0:
            st.warning(
                "High-risk services detected. Review their exposure "
                "and security configuration."
            )
        else:
            st.success(
                "No high-risk services identified in this scan."
            )

        
        # ---------------- ADVANCED SECURITY INSIGHTS ----------------

        st.divider()
        st.subheader("🧠 Advanced Security Insights")

        open_services = [
            item for item in results
            if item.get("Status") == "OPEN"
        ]

        if not open_services:
            st.success(
                "No open ports were detected. "
                "Continue monitoring your network regularly."
            )
        else:
            for item in open_services:
                port = item.get("Port")
                service = item.get("Service", "Unknown")
                risk = item.get("Risk Level", "N/A")
                recommendation = item.get(
                    "Recommendation",
                    "Review this service's security configuration."
                )

                if risk == "High":
                    st.error(
                        f"🔴 Port {port} ({service}) — HIGH RISK\n\n"
                        f"Recommendation: {recommendation}"
                    )

                elif risk == "Medium":
                    st.warning(
                        f"🟠 Port {port} ({service}) — MEDIUM RISK\n\n"
                        f"Recommendation: {recommendation}"
                    )

                else:
                    st.info(
                        f"🔵 Port {port} ({service}) — {risk} RISK\n\n"
                        f"Recommendation: {recommendation}"
                    )

            st.caption(
                "Risk levels are preliminary indicators based on "
                "port numbers and do not replace a full security audit."
            )
        
        # ---------------- OVERALL EXPOSURE INDICATOR ----------------

        st.divider()
        st.subheader("🎯 Overall Security Exposure")

        exposure_score = max(
            0,
            100 - (
                high_risk_count * 20
                + medium_risk_count * 10
                + low_risk_count * 5
            )
        )

        score_col1, score_col2 = st.columns(2)

        score_col1.metric(
            "Exposure Indicator",
            f"{exposure_score}/100"
        )

        if high_risk_count > 0:
            exposure_status = "High Exposure"
        elif medium_risk_count > 0:
            exposure_status = "Moderate Exposure"
        elif low_risk_count > 0:
            exposure_status = "Low Exposure"
        else:
            exposure_status = "No Open Ports Detected"

        score_col2.metric(
            "Exposure Status",
            exposure_status
        )

        st.progress(exposure_score / 100)

        st.caption(
            "This is an educational exposure indicator based on "
            "detected open-port risk classifications, not a "
            "formal security score or complete vulnerability assessment."
        )



        # Download PDF report

        pdf_data = generate_pdf_report(
            st.session_state.get("scan_target", target),
            results
        )

        st.download_button(
            "📄 Download PDF Report",
            data=pdf_data,
            file_name="netscan_report.pdf",
            mime="application/pdf"
        )


# =====================================================
#                  HOST DISCOVERY TAB
# =====================================================

with host_tab:

    st.subheader("Network Host Discovery")

    network_input = st.text_input(
        "Private network address",
        value="127.0.0.1/32",
        help="Example: 192.168.1.0/24"
    )

    if st.button("🌐 Discover Hosts"):

        try:
            network = ipaddress.IPv4Network(
                network_input.strip(),
                strict=False
            )

            if not (network.is_private or network.is_loopback):
                st.error(
                    "Only private or localhost networks are allowed."
                )
                st.stop()

            if network.num_addresses > 256:
                st.error(
                    "Maximum network size is 256 addresses."
                )
                st.stop()

            with st.spinner("Discovering devices..."):

                hosts = discover_network(str(network))

                st.session_state["host_results"] = hosts

            active_count = sum(
                1 for host in hosts
                if host["Status"] == "ACTIVE"
            )

            save_scan_history(
                "Host Discovery",
                str(network),
                f"{len(hosts)} addresses checked; "
                f"{active_count} active",
                results=hosts
            )   

            st.success("Host discovery completed!")

        except ValueError as error:
            st.error(str(error))

    if "host_results" in st.session_state:

        hosts = st.session_state["host_results"]

        active = [
            host for host in hosts
            if host["Status"] == "ACTIVE"
        ]

        col1, col2 = st.columns(2)

        col1.metric("Addresses Checked", len(hosts))
        col2.metric("Active Devices", len(active))

        st.subheader("Discovered Devices")

        st.dataframe(hosts, use_container_width=True)

        host_csv = io.StringIO()

        writer = csv.DictWriter(
            host_csv,
            fieldnames=["IP Address", "Hostname", "Status"]
        )

        writer.writeheader()
        writer.writerows(hosts)

        st.download_button(
            "📥 Download Host Discovery CSV",
            host_csv.getvalue(),
            "netscan_hosts.csv",
            "text/csv"
        )

# =====================================================
#                    SCAN HISTORY TAB
# =====================================================

with history_tab:

    st.subheader("📜 Previous Scan Activities")

    history_file = (
        Path(__file__).resolve().parent
        / "reports"
        / "scan_history.json"
    )

    history = []

    if history_file.exists():

        try:
            with open(
                history_file,
                "r",
                encoding="utf-8"
            ) as file:

                history = json.load(file)

            if not isinstance(history, list):
                history = []

        except (json.JSONDecodeError, OSError):
            st.error("Unable to read scan history.")

    # ---------------- SCAN HISTORY FILTERS ----------------

    if history:
        history_dates = []

        for record in history:
            try:
                scan_date = datetime.strptime(
                    record.get("Date", ""),
                    "%Y-%m-%d %H:%M:%S"
                ).date()
                history_dates.append(scan_date)
            except (ValueError, TypeError):
                continue

        if history_dates:
            st.subheader("🔎 Filter Scan History")

            filter_col1, filter_col2 = st.columns(2)

            with filter_col1:
                selected_date_range = st.date_input(
                    "📅 Select Date Range",
                    value=(min(history_dates), max(history_dates)),
                    min_value=min(history_dates),
                    max_value=max(history_dates)
                )

            with filter_col2:
                target_options = ["All Targets"] + sorted({
                    str(record.get("Target", ""))
                    for record in history
                    if record.get("Target")
                })

                selected_target = st.selectbox(
                    "🎯 Select Target IP / Network",
                    target_options
                )

            if isinstance(selected_date_range, tuple):
                start_date = selected_date_range[0]
                end_date = selected_date_range[1] if len(selected_date_range) > 1 else None
            else:
                start_date = selected_date_range
                end_date = selected_date_range

            start_date = start_date or min(history_dates)
            end_date = end_date or max(history_dates)

            filtered_history = []

            for record in history:
                try:
                    record_date = datetime.strptime(
                        record.get("Date", ""),
                        "%Y-%m-%d %H:%M:%S"
                    ).date()
                except (ValueError, TypeError):
                    continue

                date_matches = start_date <= record_date <= end_date

                target_matches = (
                    selected_target == "All Targets"
                    or str(record.get("Target", "")) == selected_target
                )

                if date_matches and target_matches:
                    filtered_history.append(record)

            history = filtered_history



    if history:

        # ---------------- SCAN ANALYTICS ----------------

        total_scans = len(history)

        port_scans = sum(
            1 for item in history
            if item.get("Scan Type") == "Port Scan"
        )

        host_scans = sum(
            1 for item in history
            if item.get("Scan Type") == "Host Discovery"
        )

        latest_scan = history[-1].get(
            "Date", "Unknown"
        )

        st.subheader("📊 Scan Analytics")

        col1, col2, col3 = st.columns(3)

        col1.metric("Total Scans", total_scans)
        col2.metric("Port Scans", port_scans)
        col3.metric("Host Discovery", host_scans)

        st.info(f"🕒 Latest Scan: {latest_scan}")


        # ---------------- SECURITY TREND ANALYSIS ----------------

        st.divider()
        st.subheader("📈 Security Trend Analysis")

        trend_rows = []

        for record in history:
            if record.get("Scan Type") != "Port Scan":
                continue

            saved_results = record.get("Results", [])

            if not isinstance(saved_results, list) or not saved_results:
                continue

            open_ports = sum(
                1 for item in saved_results
                if item.get("Status") == "OPEN"
            )

            high_risk_ports = sum(
                1 for item in saved_results
                if item.get("Status") == "OPEN"
                and item.get("Risk Level") == "High"
            )

            trend_rows.append({
                "Date": record.get("Date", "Unknown"),
                "Open Ports": open_ports,
                "High-Risk Ports": high_risk_ports
            })

        if trend_rows:
            trend_df = pd.DataFrame(trend_rows)

            trend_df = trend_df.sort_values("Date")
            trend_df = trend_df.set_index("Date")

            st.line_chart(
                trend_df,
                use_container_width=True
            )

            st.caption(
                "Trend data is based on saved port scan results "
                "matching your selected filters."
            )
        else:
            st.info(
                "No saved port scan results are available "
                "for trend analysis yet. Run a new port scan."
            )


        # ---------------- CHART 1 ----------------

        st.divider()

        st.subheader("📊 Port Security Overview")

        # Load port scan results from saved history
        port_results = []

        for record in history:
            if record.get("Scan Type") == "Port Scan":
                saved_results = record.get("Results", [])

                if isinstance(saved_results, list):
                    port_results.extend(
                        item for item in saved_results
                        if isinstance(item, dict)
            )

        if port_results:

            port_df = pd.DataFrame(port_results)

            status_values = (
                port_df["Status"]
                .astype(str)
                .str.upper()
            )

            open_count = int(
                (status_values == "OPEN").sum()
            )

            closed_count = int(
                (status_values == "CLOSED/FILTERED").sum()
            )

            port_chart_data = pd.DataFrame({
                "Status": [
                    "Open Ports",
                    "Closed/Filtered Ports"
                ],
                "Count": [
                    open_count,
                    closed_count
                ]
            })

            col1, col2 = st.columns(2)

            col1.metric("🟢 Open Ports", open_count)

            col2.metric(
                "⚪ Closed/Filtered Ports",
                closed_count
            )

            st.vega_lite_chart(
                port_chart_data,
                {
                    "mark": {
                        "type": "arc",
                        "innerRadius": 75
                    },
                    "encoding": {
                        "theta": {
                            "field": "Count",
                            "type": "quantitative"
                        },
                        "color": {
                            "field": "Status",
                            "type": "nominal"
                        },
                        "tooltip": [
                            {
                                "field": "Status",
                                "type": "nominal"
                            },
                            {
                                "field": "Count",
                                "type": "quantitative"
                            }
                        ]
                    }
                },
                use_container_width=True
            )

            # ---------------- CHART 2 ----------------

            st.divider()

            st.subheader("🛡️ Security Risk Distribution")

            high_risk_count = sum(
                1 for item in port_results
                if item.get("Risk Level") == "High"
            )

            medium_risk_count = sum(
                1 for item in port_results
                if item.get("Risk Level") == "Medium"
            )

            low_risk_count = sum(
                1 for item in port_results
                if item.get("Risk Level") == "Low"
            )

            risk_chart_data = pd.DataFrame({
                "Risk Level": [
                    "High Risk",
                    "Medium Risk",
                    "Low Risk"
                ],
                "Count": [
                    high_risk_count,
                    medium_risk_count,
                    low_risk_count
                ]
            })

            st.bar_chart(
                risk_chart_data.set_index("Risk Level"),
                use_container_width=True
            )

            risk_col1, risk_col2, risk_col3 = st.columns(3)

            risk_col1.metric(
                "🔴 High Risk",
                high_risk_count
            )

            risk_col2.metric(
                "🟠 Medium Risk",
                medium_risk_count
            )

            risk_col3.metric(
                "🟢 Low Risk",
                low_risk_count
            )

            # ---------------- CHART 3 ----------------

            st.divider()

            st.subheader("📈 Port Scan Status Distribution")

            status_counts = {
                "Open": 0,
                "Closed/Filtered": 0,
                "Timeout": 0,
                "Error": 0
            }

            for item in port_results:

                status = str(
                    item.get("Status", "")
                ).upper()

                if status == "OPEN":
                    status_counts["Open"] += 1

                elif status == "CLOSED/FILTERED":
                    status_counts["Closed/Filtered"] += 1

                elif status == "TIMEOUT":
                    status_counts["Timeout"] += 1

                elif status == "ERROR":
                    status_counts["Error"] += 1

            status_chart_data = pd.DataFrame({
                "Status": list(status_counts.keys()),
                "Count": list(status_counts.values())
            })

            st.bar_chart(
                status_chart_data.set_index("Status"),
                use_container_width=True
            )

        else:

            st.info(
                "Run a port scan to generate the security charts. "
                "Your scan history is available below."
            )

        # ---------------- SCAN RECORDS ----------------

        st.divider()

        st.subheader("📜 Scan Records")

        st.dataframe(
            history,
            use_container_width=True,
            hide_index=True
        )

        st.download_button(
            "📥 Download Scan History",
            data=json.dumps(history, indent=4),
            file_name="netscan_history.json",
            mime="application/json"
        )

        # Export filtered scan history to CSV
        history_export_df = pd.DataFrame(history)

        export_columns = [
            "Date", "Scan Type", "Target", "Details"
        ]

        history_csv = history_export_df[
            export_columns
        ].to_csv(index=False).encode("utf-8")

        st.download_button(
            "📊 Download Filtered History (CSV)",
            data=history_csv,
            file_name="netscan_filtered_history.csv",
            mime="text/csv"
        )


    else:

        st.info("No scan history available yet.")


# ---------------- FOOTER ----------------

st.divider()

st.caption(
    "NetScan | Educational Cybersecurity Project | "
    "Authorized testing only"
)
