\# MITRE ATT\&CK Mapping



\## Purpose



This document maps the lab-generated traffic patterns from this project to relevant MITRE ATT\&CK techniques. The purpose is to practice how SOC analysts connect observed network behavior to known adversary tactics, techniques, and procedures.



This mapping is for educational and defensive analysis only. The activity documented in this repository was intentionally generated in an authorized Windows lab environment.



\---



\## ATT\&CK Tactic



| Tactic    | ID     | Description                                                                                |

| --------- | ------ | ------------------------------------------------------------------------------------------ |

| Discovery | TA0007 | Techniques used by adversaries to learn about systems, services, and network environments. |



\---



\## Technique Mapping



| Observed Lab Activity                     | ATT\&CK Technique                     | Technique ID | Why It Applies                                                                              |

| ----------------------------------------- | ------------------------------------ | ------------ | ------------------------------------------------------------------------------------------- |

| Controlled TCP SYN scan using Nmap        | Network Service Discovery            | T1046        | SYN scanning can be used to identify open ports and available network services.             |

| Controlled ICMP Echo Requests using ping  | Remote System Discovery              | T1018        | Ping activity can be used to test reachability and identify remote systems.                 |

| Reviewing network traffic and connections | System Network Connections Discovery | T1049        | Network connection review can support understanding of active communications and endpoints. |



\---



\## Lab Activity Details



\### TCP SYN Scan



\*\*Command Used\*\*



```powershell

nmap -sS scanme.nmap.org

```



\*\*Mapped Technique\*\*



\* \*\*T1046 – Network Service Discovery\*\*



\*\*Reasoning\*\*



The Nmap SYN scan generated multiple TCP SYN packets associated with service discovery and port scanning behavior. In a real environment, similar traffic may indicate reconnaissance against internal or external hosts.



\*\*Wireshark Filter\*\*



```text

tcp.flags.syn == 1 \&\& tcp.flags.ack == 0

```



\---



\### ICMP Echo Activity



\*\*Command Used\*\*



```powershell

ping 8.8.8.8 -t

```



\*\*Mapped Technique\*\*



\* \*\*T1018 – Remote System Discovery\*\*



\*\*Reasoning\*\*



ICMP Echo Requests can be used to test whether a remote system is reachable. In this lab, the traffic was intentionally generated to demonstrate how host reachability checks appear during packet analysis.



\*\*Wireshark Filter\*\*



```text

icmp

```



\---



\### Network Connection Review



\*\*Mapped Technique\*\*



\* \*\*T1049 – System Network Connections Discovery\*\*



\*\*Reasoning\*\*



Reviewing source IPs, destination IPs, ports, and connection patterns helps analysts understand communication behavior. In this project, the automated script identifies top talkers and destination IPs to support basic traffic investigation.



\---



\## Detection Opportunities



| Technique                                    | Detection Opportunity                                                                                        |

| -------------------------------------------- | ------------------------------------------------------------------------------------------------------------ |

| T1046 – Network Service Discovery            | Alert on repeated SYN-only packets, sequential port attempts, or high connection attempts to multiple ports. |

| T1018 – Remote System Discovery              | Alert on unusual ICMP volume, repeated ping sweeps, or ICMP activity across many hosts.                      |

| T1049 – System Network Connections Discovery | Review unusual outbound connections, uncommon destination IPs, and unexpected port usage.                    |



\---



\## Analyst Notes



The presence of ATT\&CK-mapped behavior does not automatically mean malicious activity occurred. Context matters.



In this project, all mapped behavior was intentionally generated for defensive training and packet analysis practice.



\---



\## References



\* MITRE ATT\&CK: T1046 – Network Service Discovery

\* MITRE ATT\&CK: T1018 – Remote System Discovery

\* MITRE ATT\&CK: T1049 – System Network Connections Discovery



