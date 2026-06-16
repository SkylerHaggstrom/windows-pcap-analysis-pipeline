\# Threat Hunting Playbook



\## Objective



This playbook outlines the process used to collect and analyze network traffic in order to identify suspicious activity and establish a baseline of expected workstation behavior.



\---



\## Data Collection



\### Tool Used

\- Wireshark 4.x

\- Windows 11

\- Npcap Driver



\### Collection Method

1\. Start packet capture on the active network adapter.

2\. Capture baseline Windows background traffic.

3\. Generate controlled ICMP traffic.

4\. Generate controlled TCP SYN scan activity.

5\. Export packet capture files (.pcapng).



\---



\## Baseline Analysis



The following protocols were expected during normal workstation operation:



| Protocol | Purpose |

|-----------|-----------|

| DNS | Domain name resolution |

| TLS | Encrypted web traffic |

| TCP | General application communication |

| UDP | DNS and miscellaneous traffic |

| ICMP | Connectivity testing |



\---



\## Detection Procedures



\### DNS Analysis

Wireshark Filter:

```

dns

```



Review DNS requests for:

\- Unusual domains.

\- Excessive query volume.

\- Unexpected external services.



\---



\### ICMP Investigation



Wireshark Filter:

```

icmp

```



Review for:

\- Repeated Echo Requests.

\- High ICMP traffic volume.

\- Internal host discovery attempts.



\---



\### SYN Scan Detection



Wireshark Filter:

```

tcp.flags.syn == 1 \\\&\\\& tcp.flags.ack == 0

```



Indicators:

\- Multiple SYN packets to sequential ports.

\- Low response rates.

\- Reconnaissance behavior.



\---



\## Evidence Collection



Evidence collected during this investigation includes:

\- Packet capture files (.pcapng).

\- Wireshark screenshots.

\- Python script outputs.

\- Network statistics reports.



\---



\## Escalation Criteria



Escalate for additional review if:

\- Unknown external IPs generate repeated connections.

\- Large volumes of DNS requests occur.

\- Reconnaissance patterns (SYN scans) are observed.

\- Abnormal ICMP activity exceeds expected baselines.

