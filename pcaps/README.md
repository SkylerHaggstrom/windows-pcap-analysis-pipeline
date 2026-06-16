\# PCAP Sample Files



\## Purpose



This folder contains packet capture samples used for the Windows PCAP Analysis Pipeline project.



The PCAP files included here were generated in a controlled lab environment and are used to demonstrate basic packet analysis, traffic inspection, and automated report generation.



\---



\## Included Samples



| File                        | Description                                                        |

| --------------------------- | ------------------------------------------------------------------ |

| `samples/icmp\_recon.pcapng` | Controlled ICMP traffic generated using the Windows `ping` utility |

| `samples/syn\_scan.pcapng`   | Controlled TCP SYN scan traffic generated using Nmap               |



\---



\## Lab Traffic Summary



\### ICMP Sample



The ICMP sample was created using:



```powershell

ping 8.8.8.8 -t

```



This capture is used to show how repeated ICMP Echo Requests and Echo Replies appear in Wireshark and in automated PCAP analysis output.



\---



\### SYN Scan Sample



The SYN scan sample was created using:



```powershell

nmap -sS scanme.nmap.org

```



This capture is used to demonstrate how SYN-only TCP traffic can appear during service discovery or reconnaissance-style analysis.



\---



\## Privacy Notice



Packet captures may contain sensitive information, including:



\* Internal IP addresses

\* Hostnames

\* DNS queries

\* MAC addresses

\* Usernames

\* Local network details

\* Application traffic metadata



For that reason, only reviewed and intentionally selected sample captures should be uploaded to this repository.



Raw or private packet captures should not be committed to GitHub.



\---



\## Folder Usage



Recommended structure:



```text

pcaps/

├── README.md

├── samples/

│   ├── icmp\_recon.pcapng

│   └── syn\_scan.pcapng

├── raw/

└── private/

```



The `samples/` folder is for reviewed lab captures that are safe to share.



The `raw/` and `private/` folders are intended for local testing only and should remain excluded from Git tracking.



\---



\## Ethical Use



These PCAP files are provided for defensive cybersecurity learning and authorized lab analysis only.



Do not capture, analyze, or share network traffic from systems or networks unless you have permission.



\---



\## Analyst Note



The included captures do not represent a confirmed security incident. They were generated intentionally to support packet analysis practice, Wireshark filtering, and automated report generation.



