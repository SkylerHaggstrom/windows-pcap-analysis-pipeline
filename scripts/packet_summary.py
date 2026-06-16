from scapy.all import rdpcap
from collections import Counter
import sys

capture = rdpcap(sys.argv[1])

stats = Counter()

for pkt in capture:
    if pkt.haslayer("TCP"):
        stats["TCP"] += 1
    if pkt.haslayer("UDP"):
        stats["UDP"] += 1
    if pkt.haslayer("ICMP"):
        stats["ICMP"] += 1

print("=" * 30)
print("Packet Summary")
print("=" * 30)

for k, v in stats.items():
    print(f"{k}: {v}")
