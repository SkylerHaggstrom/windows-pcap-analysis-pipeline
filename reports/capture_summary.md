\# Capture Summary Report



\## Objective



The objective of this exercise was to collect and analyze network traffic in order to establish a baseline of workstation behavior and examine simulated reconnaissance activity.



\---



\## Laboratory Environment



| Component | Description |

|------------|------------|

| Operating System | Windows 11 |

| Packet Capture Tool | Wireshark |

| Traffic Generation | Windows Ping Utility, Nmap |

| Analysis Language | Python 3 |

| Version Control | Git / GitHub |



\---



\## Data Collection Procedure



Traffic was collected using Wireshark while performing two controlled testing scenarios:



1\. Continuous ICMP Echo Request generation using:

&#x20;  - `ping 8.8.8.8 -t`

2\. TCP SYN scan generation using:

&#x20;  - `nmap -sS scanme.nmap.org`



Packet captures were exported in PCAPNG format for subsequent analysis and documentation.



\---



\## Packet Capture Artifacts



| File | Description |

|------|-------------|

| baseline\_capture.pcapng | Baseline workstation traffic |

| icmp\_recon.pcapng | Controlled ICMP connectivity testing |

| syn\_scan.pcapng | Controlled TCP SYN reconnaissance scan |



\---



\## Summary of Findings



\### ICMP Analysis



Packet inspection confirmed repeated ICMP Echo Request and Echo Reply traffic consistent with Windows connectivity testing. Communication remained stable throughout the capture period.



\### SYN Scan Analysis



Packet inspection identified multiple TCP SYN packets generated during an Nmap SYN scan. Traffic patterns reflected expected reconnaissance behavior associated with service enumeration.



\### Baseline Observations



In addition to controlled testing traffic, standard Windows networking activity and routine protocol communications were observed.



\---



\## Evidence Collected



\- Wireshark packet captures.

\- Protocol-specific display filter results.

\- Python script output.

\- Investigation screenshots.

\- Technical documentation and analyst notes.



\---



\## Recommendations



\- Expand the environment with Suricata IDS integration.

\- Forward network telemetry into Splunk or Elastic.

\- Automate packet summarization using Python utilities.

\- Add Zeek metadata extraction for advanced investigations.



\---



\## Conclusion



This project successfully demonstrates a repeatable workflow for packet acquisition, network traffic analysis, and the identification of reconnaissance techniques using open-source tools within a Windows-based SOC home lab.

