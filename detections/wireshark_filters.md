\# Wireshark Investigation Filters



The following display filters were used throughout the investigation process.



| Investigation Purpose | Display Filter |

|-----------------------|---------------|

| ICMP Analysis | `icmp` |

| TCP SYN Packet Review | `tcp.flags.syn == 1 \&\& tcp.flags.ack == 0` |

| TCP Traffic | `tcp` |

| UDP Traffic | `udp` |

| DNS Requests (if present) | `dns` |

| HTTP Traffic (if present) | `http` |



\---



\## ICMP Investigation



\*\*Filter\*\*



```text

icmp

```



\*\*Purpose\*\*

\- Display Echo Requests and Echo Replies.

\- Review connectivity testing activity.

\- Identify host discovery behavior.



\---



\## SYN Scan Investigation



\*\*Filter\*\*



```text

tcp.flags.syn == 1 \&\& tcp.flags.ack == 0

```



\*\*Purpose\*\*

\- Display initial TCP connection attempts.

\- Identify reconnaissance activity.

\- Review incomplete TCP handshakes.



\---



\## General TCP Review



\*\*Filter\*\*



```text

tcp

```



Used to review overall TCP communication and validate connection establishment.



\---



\## General UDP Review



\*\*Filter\*\*



```text

udp

```



Used to inspect non-TCP network traffic and establish baseline protocol distribution.



\---



\## Analyst Workflow



1\. Acquire packet capture.

2\. Apply protocol-specific filters.

3\. Identify anomalous traffic.

4\. Document observations.

5\. Export evidence for reporting.



\---



\## Future Enhancements



\- Add Suricata signature mappings.

\- Create Sigma detection rules.

\- Integrate with Splunk or Elastic SIEM.

\- Automate IOC extraction using Python.

