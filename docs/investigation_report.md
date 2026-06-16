\# Network Investigation Report



\## Executive Summary



A network traffic acquisition and analysis exercise was conducted to establish baseline workstation activity and investigate simulated reconnaissance events. Packet captures were collected using Wireshark and analyzed using protocol-specific filters and custom Python utilities.



\---



\## Scope



This investigation included:

\- Baseline traffic collection.

\- DNS request analysis.

\- ICMP activity analysis.

\- TCP SYN scan analysis.

\- Packet summary generation.



\---



\## Environment



| Component | Value |

|------------|--------|

| Operating System | Windows 11 |

| Packet Capture Tool | Wireshark |

| Scripting Language | Python 3 |

| Analysis Utilities | Custom Python Scripts |

| Reconnaissance Tool | Nmap |



\---



\## Methodology



Traffic was collected from the active workstation interface during standard browsing activity and controlled testing scenarios. Protocol-specific Wireshark display filters were used to isolate relevant traffic for analysis.



The resulting packet captures were exported and processed using custom Python utilities to generate summary statistics.



\---



\## Findings



\### Baseline Traffic



Normal workstation traffic consisted primarily of:

\- DNS requests.

\- TLS encrypted sessions.

\- Standard TCP communications.



\### Packet Analysis



Packet analysis focused primarily on baseline Windows network traffic and controlled ICMP and TCP SYN reconnaissance scenarios generated for defensive analysis purposes.



\### ICMP Analysis



Controlled ICMP traffic generated repetitive Echo Request and Echo Reply packets, demonstrating how connectivity testing appears during packet inspection.



\### SYN Scan Analysis



A controlled TCP SYN scan generated multiple SYN packets without completed TCP handshakes, producing packet patterns commonly associated with network reconnaissance activity.



\---



\## Evidence Collected



\- icmp\_recon.pcapng

\- syn\_scan.pcapng

\- Wireshark protocol hierarchy screenshots.

\- Python packet summary output.

\- DNS extraction report.



\---



\## Conclusion



The investigation successfully demonstrated packet acquisition, protocol analysis, and the identification of basic reconnaissance patterns within a controlled environment. The workflow provides a repeatable methodology for future network traffic investigations.



\---



\## Future Improvements



\- Suricata IDS integration.

\- Zeek metadata collection.

\- Splunk log ingestion.

\- Automated IOC generation.

\- Dashboard visualization using Grafana.

