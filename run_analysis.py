#!/usr/bin/env python3

"""
Windows PCAP Analysis Pipeline

Purpose:
    Analyze a PCAP/PCAPNG file and generate basic SOC-style investigation artifacts.

Authorized Use:
    This tool is intended for defensive cybersecurity learning, authorized lab analysis,
    and packet capture review only.
"""

import argparse
import json
import sys
from collections import Counter
from datetime import datetime
from pathlib import Path

try:
    from scapy.all import rdpcap, IP, TCP, UDP, ICMP, DNSQR
except ImportError:
    print("[!] Missing dependency: scapy")
    print("[+] Install it with: pip install -r requirements.txt")
    sys.exit(1)


def decode_dns_query(query):
    """Safely decode DNS query names from packet data."""
    try:
        if isinstance(query, bytes):
            return query.decode(errors="ignore").rstrip(".")
        return str(query).rstrip(".")
    except Exception:
        return "Unable to decode DNS query"


def analyze_pcap(pcap_path):
    """Analyze packets from a PCAP/PCAPNG file."""
    packets = rdpcap(str(pcap_path))

    results = {
        "pcap_file": str(pcap_path),
        "total_packets": len(packets),
        "ip_packets": 0,
        "tcp_packets": 0,
        "udp_packets": 0,
        "icmp_packets": 0,
        "tcp_syn_only_packets": 0,
        "top_source_ips": Counter(),
        "top_destination_ips": Counter(),
        "top_destination_ports": Counter(),
        "dns_queries": Counter(),
    }

    for packet in packets:
        if IP in packet:
            src_ip = packet[IP].src
            dst_ip = packet[IP].dst

            results["ip_packets"] += 1
            results["top_source_ips"][src_ip] += 1
            results["top_destination_ips"][dst_ip] += 1

        if TCP in packet:
            results["tcp_packets"] += 1
            results["top_destination_ports"][packet[TCP].dport] += 1

            tcp_flags = int(packet[TCP].flags)
            syn_flag_set = bool(tcp_flags & 0x02)
            ack_flag_set = bool(tcp_flags & 0x10)

            if syn_flag_set and not ack_flag_set:
                results["tcp_syn_only_packets"] += 1

        if UDP in packet:
            results["udp_packets"] += 1
            results["top_destination_ports"][packet[UDP].dport] += 1

        if ICMP in packet:
            results["icmp_packets"] += 1

        if DNSQR in packet:
            dns_query = decode_dns_query(packet[DNSQR].qname)
            results["dns_queries"][dns_query] += 1

    return results


def build_indicators(results):
    """Create simple investigation indicators based on packet characteristics."""
    indicators = []

    if results["icmp_packets"] > 0:
        indicators.append("ICMP activity observed")

    if results["tcp_syn_only_packets"] >= 10:
        indicators.append("Potential TCP SYN scan pattern observed")
    elif results["tcp_syn_only_packets"] > 0:
        indicators.append("TCP SYN activity observed")

    if results["dns_queries"]:
        indicators.append("DNS query activity observed")

    if not indicators:
        indicators.append("No notable indicators observed based on this script's basic checks")

    return indicators


def counter_to_dict(counter):
    """Convert Counter objects into JSON-safe dictionaries."""
    return {str(key): value for key, value in counter.items()}


def write_reports(results, output_dir):
    """Write analysis results to text, markdown, and JSON report files."""
    output_dir.mkdir(parents=True, exist_ok=True)

    packet_summary = output_dir / "packet_summary.txt"
    dns_report = output_dir / "dns_report.txt"
    top_talkers = output_dir / "top_talkers.txt"
    ioc_report = output_dir / "generated_ioc_report.md"
    json_report = output_dir / "analysis_results.json"

    with open(packet_summary, "w", encoding="utf-8") as file:
        file.write("Windows PCAP Analysis Pipeline - Packet Summary\n")
        file.write("=" * 55 + "\n\n")
        file.write(f"PCAP File: {results['pcap_file']}\n")
        file.write(f"Total Packets: {results['total_packets']}\n")
        file.write(f"IP Packets: {results['ip_packets']}\n")
        file.write(f"TCP Packets: {results['tcp_packets']}\n")
        file.write(f"UDP Packets: {results['udp_packets']}\n")
        file.write(f"ICMP Packets: {results['icmp_packets']}\n")
        file.write(f"TCP SYN-Only Packets: {results['tcp_syn_only_packets']}\n")

    with open(dns_report, "w", encoding="utf-8") as file:
        file.write("DNS Query Report\n")
        file.write("=" * 20 + "\n\n")

        if results["dns_queries"]:
            for query, count in results["dns_queries"].most_common():
                file.write(f"{query}: {count}\n")
        else:
            file.write("No DNS queries observed in this capture.\n")

    with open(top_talkers, "w", encoding="utf-8") as file:
        file.write("Top Talkers Report\n")
        file.write("=" * 20 + "\n\n")

        file.write("Top Source IPs:\n")
        if results["top_source_ips"]:
            for ip, count in results["top_source_ips"].most_common(10):
                file.write(f"{ip}: {count}\n")
        else:
            file.write("No source IPs observed.\n")

        file.write("\nTop Destination IPs:\n")
        if results["top_destination_ips"]:
            for ip, count in results["top_destination_ips"].most_common(10):
                file.write(f"{ip}: {count}\n")
        else:
            file.write("No destination IPs observed.\n")

        file.write("\nTop Destination Ports:\n")
        if results["top_destination_ports"]:
            for port, count in results["top_destination_ports"].most_common(10):
                file.write(f"{port}: {count}\n")
        else:
            file.write("No destination ports observed.\n")

    indicators = build_indicators(results)

    with open(ioc_report, "w", encoding="utf-8") as file:
        file.write("# Generated IOC Report\n\n")
        file.write("## Summary\n\n")
        file.write("This report was generated by the Windows PCAP Analysis Pipeline.\n\n")

        file.write("## Packet Counts\n\n")
        file.write(f"- Total packets: {results['total_packets']}\n")
        file.write(f"- IP packets: {results['ip_packets']}\n")
        file.write(f"- TCP packets: {results['tcp_packets']}\n")
        file.write(f"- UDP packets: {results['udp_packets']}\n")
        file.write(f"- ICMP packets: {results['icmp_packets']}\n")
        file.write(f"- TCP SYN-only packets: {results['tcp_syn_only_packets']}\n")

        file.write("\n## Observed Indicators\n\n")
        for indicator in indicators:
            file.write(f"- {indicator}\n")

        file.write("\n## Notes\n\n")
        file.write(
            "These findings are based on basic packet characteristics and should be reviewed "
            "with packet-level evidence in Wireshark before making final conclusions.\n"
        )

    json_ready = {
        "pcap_file": results["pcap_file"],
        "total_packets": results["total_packets"],
        "ip_packets": results["ip_packets"],
        "tcp_packets": results["tcp_packets"],
        "udp_packets": results["udp_packets"],
        "icmp_packets": results["icmp_packets"],
        "tcp_syn_only_packets": results["tcp_syn_only_packets"],
        "top_source_ips": counter_to_dict(results["top_source_ips"]),
        "top_destination_ips": counter_to_dict(results["top_destination_ips"]),
        "top_destination_ports": counter_to_dict(results["top_destination_ports"]),
        "dns_queries": counter_to_dict(results["dns_queries"]),
        "observed_indicators": indicators,
    }

    with open(json_report, "w", encoding="utf-8") as file:
        json.dump(json_ready, file, indent=4)

    return [
        packet_summary,
        dns_report,
        top_talkers,
        ioc_report,
        json_report,
    ]


def main():
    parser = argparse.ArgumentParser(
        description="Analyze a PCAP/PCAPNG file and generate SOC-style reports."
    )

    parser.add_argument(
        "pcap_file",
        help="Path to the PCAP or PCAPNG file to analyze."
    )

    parser.add_argument(
        "-o",
        "--output",
        default="reports/generated",
        help="Output folder for generated reports. Default: reports/generated"
    )

    args = parser.parse_args()

    pcap_path = Path(args.pcap_file)

    if not pcap_path.exists():
        print(f"[!] File not found: {pcap_path}")
        sys.exit(1)

    if pcap_path.suffix.lower() not in [".pcap", ".pcapng"]:
        print("[!] Invalid file type. Please provide a .pcap or .pcapng file.")
        sys.exit(1)

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    output_dir = Path(args.output) / f"{pcap_path.stem}_{timestamp}"

    try:
        print(f"[+] Analyzing: {pcap_path}")
        results = analyze_pcap(pcap_path)

        if results["total_packets"] == 0:
            print("[!] Capture contains no packets.")
            sys.exit(1)

        report_files = write_reports(results, output_dir)

        print("[+] Analysis complete.")
        print(f"[+] Reports saved to: {output_dir}")

        for report in report_files:
            print(f"    - {report}")

    except Exception as error:
        print(f"[!] Error while analyzing PCAP: {error}")
        sys.exit(1)


if __name__ == "__main__":
    main()