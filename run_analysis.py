from scapy.all import rdpcap, IP, TCP, UDP, ICMP, DNSQR
from collections import Counter
from datetime import datetime
import os
import sys

# -----------------------------
# Check Arguments
# -----------------------------
if len(sys.argv) != 2:
    print("Usage: python run_analysis.py <pcap_file>")
    sys.exit(1)

pcap_file = sys.argv[1]

if not os.path.exists(pcap_file):
    print(f"[!] File not found: {pcap_file}")
    sys.exit(1)

print("=" * 55)
print("       Network Detection Toolkit v1.0")
print("=" * 55)
print(f"[+] Loading: {pcap_file}")

# -----------------------------
# Load Capture
# -----------------------------
packets = rdpcap(pcap_file)

protocols = Counter()
dest_ips = Counter()
dns_queries = set()

icmp_count = 0
syn_count = 0

# -----------------------------
# Analyze Packets
# -----------------------------
for pkt in packets:

    if pkt.haslayer(TCP):
        protocols["TCP"] += 1

    if pkt.haslayer(UDP):
        protocols["UDP"] += 1

    if pkt.haslayer(ICMP):
        protocols["ICMP"] += 1
        icmp_count += 1

    if pkt.haslayer(IP):
        dest_ips[pkt[IP].dst] += 1

    if pkt.haslayer(DNSQR):
        try:
            dns_queries.add(pkt[DNSQR].qname.decode().rstrip("."))
        except:
            pass

    if pkt.haslayer(TCP):
        flags = pkt[TCP].flags
        if flags == 0x02:  # SYN only
            syn_count += 1

# -----------------------------
# Create Reports Folder
# -----------------------------
os.makedirs("reports", exist_ok=True)

# -----------------------------
# Packet Summary Report
# -----------------------------
with open("reports/packet_summary.txt", "w") as f:
    f.write("Packet Summary Report\n")
    f.write("=" * 30 + "\n")
    for proto, count in protocols.items():
        f.write(f"{proto}: {count}\n")

# -----------------------------
# DNS Report
# -----------------------------
with open("reports/dns_report.txt", "w") as f:
    f.write("DNS Query Report\n")
    f.write("=" * 30 + "\n")

    if dns_queries:
        for query in sorted(dns_queries):
            f.write(query + "\n")
    else:
        f.write("No DNS queries detected.\n")

# -----------------------------
# Top Talkers Report
# -----------------------------
with open("reports/top_talkers.txt", "w") as f:
    f.write("Top Destination IPs\n")
    f.write("=" * 30 + "\n")

    for ip, count in dest_ips.most_common(10):
        f.write(f"{ip:<20} {count}\n")

# -----------------------------
# IOC Report
# -----------------------------
with open("reports/generated_ioc_report.md", "w") as f:

    f.write("# Automated IOC Report\n\n")
    f.write(f"**Analysis Time:** {datetime.now()}\n\n")
    f.write(f"**PCAP File:** {os.path.basename(pcap_file)}\n\n")

    f.write("## Protocol Summary\n")
    for proto, count in protocols.items():
        f.write(f"- {proto}: {count} packets\n")

    f.write("\n## Indicators Identified\n")

    if icmp_count > 0:
        f.write(f"- ICMP activity detected ({icmp_count} packets).\n")

    if syn_count > 0:
        f.write(f"- TCP SYN activity detected ({syn_count} SYN packets).\n")

    if not dns_queries:
        f.write("- No DNS queries observed.\n")

    f.write("\n## Top Destination IPs\n")
    for ip, count in dest_ips.most_common(5):
        f.write(f"- {ip} ({count} packets)\n")

    f.write("\n## Analyst Assessment\n")
    f.write(
        "Traffic patterns are consistent with controlled laboratory "
        "network analysis and simulated reconnaissance activity.\n"
    )

# -----------------------------
# Console Output
# -----------------------------
print("\nAnalysis Complete.\n")
print("Protocol Counts")
print("-" * 30)

for proto, count in protocols.items():
    print(f"{proto:<10}: {count}")

print("\nTop Destination IPs")
print("-" * 30)

for ip, count in dest_ips.most_common(5):
    print(f"{ip:<20} {count}")

print("\nGenerated Reports")
print("-" * 30)
print("reports\\packet_summary.txt")
print("reports\\dns_report.txt")
print("reports\\top_talkers.txt")
print("reports\\generated_ioc_report.md")

print("\nDone.")
