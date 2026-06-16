# Windows PCAP Analysis Pipeline

> **Windows-Based Automated PCAP Analysis & Threat Hunting Toolkit**  
> A lightweight SOC-style project for collecting, analyzing, and documenting network traffic using Wireshark, Python, PowerShell, and Nmap.

---

## Overview

The **Windows PCAP Analysis Pipeline** is a Windows-based cybersecurity project designed to demonstrate practical network monitoring, packet analysis, and basic threat hunting workflows. The toolkit combines manual packet inspection with automated Python analysis to provide a repeatable process for investigating packet capture (PCAP) files.

Unlike a simple Wireshark lab, this repository focuses on building a small but realistic analyst workflow:
- Capture network traffic.
- Generate controlled reconnaissance activity.
- Analyze packet captures.
- Automate report generation.
- Document findings and preserve evidence.

The project was developed as a portfolio and learning exercise modeled after entry-level SOC analyst and network security operations tasks.

---

## Features

- Automated PCAP ingestion and analysis.
- Packet capture using Wireshark.
- ICMP and TCP SYN reconnaissance simulation.
- Protocol and packet count statistics.
- Top destination IP identification.
- DNS query extraction.
- Automatic IOC report generation.
- Reusable Wireshark detection filters.
- Threat hunting playbook and investigation documentation.
- Windows-native workflow using Python and PowerShell.

---

## Project Workflow

```text
              +----------------------+
              |  Windows Workstation |
              +----------+-----------+
                         |
                         v
              +----------------------+
              |     Wireshark         |
              | Packet Acquisition    |
              +----------+-----------+
                         |
           +-------------+--------------+
           |                            |
           v                            v
+---------------------+      +----------------------+
|  ICMP Traffic        |      |  TCP SYN Scan        |
| ping 8.8.8.8 -t      |      | nmap -sS scanme...   |
+-----------+----------+      +----------+-----------+
            \                            /
             \                          /
              +------------------------+
              |   Automated Analysis   |
              |   run_analysis.py      |
              +-----------+------------+
                          |
                          v
              +------------------------+
              |  Generated Reports &   |
              |  Investigation Artifacts|
              +------------------------+
```

---

## Repository Structure

```text
network-detection-toolkit/
│
├── README.md
├── LICENSE
├── CHANGELOG.md
├── requirements.txt
├── run_analysis.py
├── analyze_pcap.bat
│
├── assets/
│   ├── banner.png
│   └── architecture.png
│
├── docs/
│   ├── hunting_playbook.md
│   ├── investigation_report.md
│   ├── incident_ticket.md
│   └── screenshots/
│
├── detections/
│   ├── wireshark_filters.md
│   ├── suspicious_patterns.md
│   └── mitre_mapping.md
│
├── pcaps/
│   ├── icmp_recon.pcapng
│   └── syn_scan.pcapng
│
├── reports/
│   ├── capture_summary.md
│   ├── ioc_report.md
│   ├── packet_summary.txt
│   ├── dns_report.txt
│   ├── top_talkers.txt
│   └── generated_ioc_report.md
│
├── scripts/
│   ├── packet_summary.py
│   ├── dns_extractor.py
│   └── top_talkers.py
│
└── powershell/
    └── collect_network_info.ps1
```

---

## Laboratory Environment

| Component | Technology |
|------------|------------|
| Operating System | Windows 11 |
| Packet Capture | Wireshark |
| Traffic Generation | Windows Ping Utility / Nmap |
| Automation | Python 3 |
| Scripting | PowerShell |
| Packet Processing | Scapy |
| Version Control | Git & GitHub |

---

## Investigation Scenarios

### 1. Baseline Traffic Collection
Captured and analyzed standard workstation traffic to establish expected network behavior.

**Artifact:** `baseline_capture.pcapng`

---

### 2. ICMP Activity Analysis

Generated controlled ICMP Echo Request traffic using:

```powershell
ping 8.8.8.8 -t
```

The resulting packet capture demonstrates how network connectivity tests and host discovery activity appear during packet inspection.

**Artifact:** `icmp_recon.pcapng`

---

### 3. TCP SYN Reconnaissance Analysis

Generated controlled reconnaissance traffic using:

```powershell
nmap -sS scanme.nmap.org
```

The packet capture contains SYN packets that resemble common network service discovery techniques.

**Artifact:** `syn_scan.pcapng`

---

## Automated PCAP Analysis

The centerpiece of the project is the automated analysis pipeline.

Instead of manually running multiple scripts, a single command processes the packet capture and generates investigation artifacts.

### Usage

```powershell
python run_analysis.py pcaps\syn_scan.pcapng
```

Or, using the Windows batch launcher:

```powershell
.\analyze_pcap.bat pcaps\syn_scan.pcapng
```

### Automated Analysis Workflow

The automation pipeline performs the following tasks:

- Loads the selected PCAP file.
- Counts observed network protocols.
- Identifies top destination IP addresses.
- Extracts DNS queries (when present).
- Detects ICMP activity.
- Detects TCP SYN reconnaissance patterns.
- Generates analyst-ready reports.
- Exports investigation artifacts to the `reports/` directory.

---

## Generated Reports

Running `run_analysis.py` automatically creates:

| Report | Description |
|----------|-------------|
| `packet_summary.txt` | Protocol and packet count summary |
| `dns_report.txt` | Extracted DNS queries |
| `top_talkers.txt` | Most frequently contacted destination IPs |
| `generated_ioc_report.md` | Automatically generated IOC and findings report |

Additional manually documented reports include:

- `capture_summary.md`
- `ioc_report.md`
- `investigation_report.md`
- `hunting_playbook.md`
- `incident_ticket.md`

---

## Detection & Threat Hunting Resources

The repository includes reusable analyst documentation:

| File | Purpose |
|-------|----------|
| `wireshark_filters.md` | Common packet analysis filters |
| `suspicious_patterns.md` | Network behaviors and detection notes |
| `mitre_mapping.md` | MITRE ATT&CK technique references |
| `hunting_playbook.md` | Standardized threat hunting workflow |
| `incident_ticket.md` | Example SOC investigation ticket |

---

## Example Wireshark Filters

| Activity | Filter |
|-----------|----------|
| ICMP Analysis | `icmp` |
| TCP Traffic | `tcp` |
| UDP Traffic | `udp` |
| DNS Queries | `dns` |
| SYN Scan Detection | `tcp.flags.syn == 1 && tcp.flags.ack == 0` |

---

## Example Output

```text
=======================================================
       Windows PCAP Analysis Pipeline v1.0
=======================================================

[+] Loading: pcaps\syn_scan.pcapng

Analysis Complete.

Protocol Counts
------------------------------
TCP       : 438
UDP       : 14
ICMP      : 0

Top Destination IPs
------------------------------
45.xx.xx.xx           112
8.8.8.8               44

Generated Reports
------------------------------
reports\packet_summary.txt
reports\dns_report.txt
reports\top_talkers.txt
reports\generated_ioc_report.md

Done.
```

---

## MITRE ATT&CK Mapping

| Observed Activity | ATT&CK Technique |
|-------------------|------------------|
| ICMP Host Discovery | T1018 – Remote System Discovery |
| TCP SYN Reconnaissance | T1046 – Network Service Scanning |
| Network Traffic Analysis | Defensive Network Monitoring |

---

## Future Enhancements

- Suricata IDS integration.
- Zeek metadata generation.
- Splunk or Elastic SIEM ingestion.
- Sigma detection rule development.
- JSON export for automated analysis results.
- IOC extraction and alert generation.
- Automated dashboard visualization.

---

## Disclaimer

All packet captures and suspicious traffic patterns included in this repository were intentionally generated within a controlled laboratory environment for defensive cybersecurity education and portfolio development. No unauthorized scanning or malicious activity was performed.

---

## Skills Demonstrated

- Network Traffic Analysis
- Packet Capture & Inspection
- Wireshark Filtering
- Python Automation
- PCAP Processing
- Threat Hunting
- Basic Detection Engineering
- Network Reconnaissance Analysis
- Technical Documentation
- Git & GitHub Version Control

---

## Author

**Skyler Haggstrom**

Windows-based SOC analyst home lab focused on network traffic analysis, detection engineering fundamentals, and practical blue team workflows.