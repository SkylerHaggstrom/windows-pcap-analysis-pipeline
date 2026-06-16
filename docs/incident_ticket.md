\# Incident Ticket: WPCAP-001



\## Title



Controlled ICMP and TCP SYN Activity Observed During PCAP Analysis Lab



\---



\## Ticket Metadata



| Field            | Value                                      |

| ---------------- | ------------------------------------------ |

| Ticket ID        | WPCAP-001                                  |

| Status           | Closed                                     |

| Severity         | Low                                        |

| Category         | Network Traffic Analysis                   |

| Environment      | Authorized Windows Lab                     |

| Detection Source | Wireshark / Automated PCAP Analysis Script |

| Analyst          | Skyler Haggstrom                           |

| Disposition      | Authorized Lab Activity                    |



\---



\## Executive Summary



During a controlled packet capture exercise, ICMP traffic and TCP SYN activity were observed and analyzed as part of a Windows-based PCAP analysis lab. The traffic was intentionally generated to practice packet inspection, Wireshark filtering, and automated report generation using Python.



No evidence of unauthorized activity or system compromise was identified. The observed traffic was confirmed to be part of an authorized lab scenario.



\---



\## Activity Observed



Two controlled traffic scenarios were reviewed:



1\. ICMP Echo Request and Echo Reply traffic generated using the Windows ping utility.

2\. TCP SYN traffic generated using Nmap against the official Nmap test host.



These scenarios were used to demonstrate how basic reconnaissance-style activity appears during packet-level analysis.



\---



\## Commands Used



\### ICMP Activity



```powershell

ping 8.8.8.8 -t

```



\### TCP SYN Scan Activity



```powershell

nmap -sS scanme.nmap.org

```



\---



\## Evidence Reviewed



| Artifact                          | Description                                               |

| --------------------------------- | --------------------------------------------------------- |

| `pcaps/samples/icmp\_recon.pcapng` | Packet capture containing controlled ICMP activity        |

| `pcaps/samples/syn\_scan.pcapng`   | Packet capture containing controlled TCP SYN scan traffic |

| `reports/generated/`              | Automatically generated analysis reports                  |

| `docs/screenshots/`               | Wireshark and script output screenshots                   |

| `detections/wireshark\_filters.md` | Filters used during packet inspection                     |



\---



\## Analysis Performed



The following analysis steps were completed:



1\. Loaded PCAP files into Wireshark.

2\. Applied protocol-specific display filters.

3\. Reviewed ICMP Echo Request and Echo Reply traffic.

4\. Reviewed TCP SYN-only packets.

5\. Ran the automated analysis script against the sample PCAP files.

6\. Reviewed generated packet summary, top talkers, DNS, and IOC reports.

7\. Documented findings in a SOC-style format.



\---



\## Wireshark Filters Used



| Purpose          | Filter                                     |

| ---------------- | ------------------------------------------ |

| ICMP Analysis    | `icmp`                                     |

| TCP Review       | `tcp`                                      |

| SYN-only Packets | `tcp.flags.syn == 1 \&\& tcp.flags.ack == 0` |

| DNS Review       | `dns`                                      |



\---



\## Findings



\### Finding 1: ICMP Activity Observed



Repeated ICMP Echo Requests and Echo Replies were observed in the ICMP capture. This activity was consistent with the authorized use of the Windows ping utility.



\*\*Assessment:\*\* Expected lab activity.



\---



\### Finding 2: TCP SYN Activity Observed



TCP SYN-only packets were observed in the SYN scan capture. This pattern is commonly associated with network service discovery and reconnaissance, but in this case it was intentionally generated using Nmap in a controlled lab environment.



\*\*Assessment:\*\* Expected lab activity.



\---



\### Finding 3: No Evidence of Compromise



No evidence of unauthorized access, malware activity, data exfiltration, or system compromise was identified during this review.



\*\*Assessment:\*\* No incident confirmed.



\---



\## Impact



No production systems, third-party systems, or unauthorized networks were impacted by this activity. The traffic was generated for educational purposes within an authorized lab workflow.



\---



\## Containment and Response



No containment action was required because the activity was authorized and expected.



Recommended response actions for a real-world environment would include:



\* Confirm whether scanning activity was authorized.

\* Identify the source host.

\* Review destination ports and services.

\* Correlate with endpoint and firewall logs.

\* Escalate if activity was unexpected or unauthorized.



\---



\## Lessons Learned



This exercise demonstrated:



\* How ICMP traffic appears during packet analysis.

\* How TCP SYN scan behavior appears in Wireshark.

\* How automated scripts can support basic PCAP review.

\* Why analyst validation is still required after automated detection.

\* How to preserve evidence and document findings clearly.



\---



\## Final Disposition



\*\*Closed — Authorized Laboratory Activity\*\*



The observed ICMP and TCP SYN traffic was intentionally generated for a controlled Windows PCAP analysis lab. No further action is required.



