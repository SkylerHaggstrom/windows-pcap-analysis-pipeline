\# Suspicious Network Patterns Reference



\## Overview



This document summarizes network behaviors observed and investigated during the Windows PCAP Analysis Pipeline. All suspicious activity described below was intentionally generated within a controlled environment for educational and defensive analysis purposes.



\---



\## ICMP Echo Activity



\### Description



A continuous ICMP Echo Request sequence was generated using the Windows `ping` utility:



```powershell

ping 8.8.8.8 -t

```



\### Purpose



This traffic was used to demonstrate how network connectivity tests and basic host discovery activity appear during packet-level inspection.



\### Analyst Observations



\- Repeated ICMP Echo Requests.

\- Matching ICMP Echo Replies.

\- Consistent communication between the local workstation and the destination host.

\- No abnormal packet fragmentation or malformed packets observed.



\### Wireshark Filter



```text

icmp

```



\---



\## TCP SYN Scan Activity



\### Description



A controlled TCP SYN scan was performed using Nmap:



```powershell

nmap -sS scanme.nmap.org

```



\### Purpose



The objective was to generate reconnaissance-style traffic patterns that can be identified during network investigations.



\### Analyst Observations



\- Multiple outbound TCP SYN packets.

\- Sequential connection attempts to remote ports.

\- Packet patterns consistent with host and service enumeration.

\- Traffic generated intentionally in a controlled lab environment.



\### Wireshark Filter



```text

tcp.flags.syn == 1 \&\& tcp.flags.ack == 0

```



\---



\## Normal Background Traffic



During packet collection, standard Windows operating system traffic and local network communication were also observed. These baseline packets provide useful context when distinguishing expected activity from simulated reconnaissance events.



\---



\## Investigation Workflow



1\. Capture traffic using Wireshark.

2\. Isolate protocols using display filters.

3\. Review packet patterns and communication flows.

4\. Compare observed behavior to expected baseline activity.

5\. Preserve evidence and document findings.



\---



\## Analyst Notes



This repository does not contain evidence of malicious compromise. All ICMP and SYN scan traffic was intentionally generated to emulate common reconnaissance techniques and provide realistic packet captures for defensive analysis exercises.

