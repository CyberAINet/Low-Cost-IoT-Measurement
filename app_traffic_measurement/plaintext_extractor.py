#!/usr/bin/env python3
"""
Plaintext Content Extraction from PCAP Files

Extracts human-readable payloads from raw traffic and skips encrypted and
binary data. The output is matched against keyword_library.xlsx.
"""

import argparse
import glob
import os
import string

import pandas as pd
from scapy.all import IP, IPv6, PcapReader, Raw, TCP, UDP

PRINTABLE = set(string.printable.encode())
MIN_LENGTH = 10
MIN_PRINTABLE_RATIO = 0.7
MAX_CONTENT = 1000


def is_readable(payload):
    """Check whether a payload is human-readable text"""
    if len(payload) < MIN_LENGTH:
        return False
    return sum(byte in PRINTABLE for byte in payload) / len(payload) >= MIN_PRINTABLE_RATIO


def extract_capture(pcap_file):
    """Extract the readable payloads of one capture"""
    name = os.path.splitext(os.path.basename(pcap_file))[0]
    rows = []
    with PcapReader(pcap_file) as packets:
        for pkt in packets:
            ip = pkt.getlayer(IP) or pkt.getlayer(IPv6)
            l4 = pkt.getlayer(TCP) or pkt.getlayer(UDP)
            if ip is None or l4 is None or Raw not in pkt:
                continue
            payload = bytes(pkt[Raw].load)
            if is_readable(payload):
                rows.append({
                    "capture": name, "timestamp": float(pkt.time),
                    "protocol": "TCP" if TCP in pkt else "UDP",
                    "src": ip.src, "dst": ip.dst, "dst_port": l4.dport,
                    "content": payload[:MAX_CONTENT].decode("utf-8", errors="replace"),
                })
    print(f"{name}: {len(rows)} plaintext payloads")
    return rows


def main():
    parser = argparse.ArgumentParser(description="Extract plaintext payloads from PCAP files")
    parser.add_argument("input", help="PCAP file or directory")
    parser.add_argument("--output", "-o", default="plaintext_traffic.csv", help="Output CSV file")
    args = parser.parse_args()

    files = (sorted(glob.glob(os.path.join(args.input, "*.pcap")))
             if os.path.isdir(args.input) else [args.input])
    rows = [row for path in files for row in extract_capture(path)]
    pd.DataFrame(rows).to_csv(args.output, index=False, encoding="utf-8-sig")
    print(f"Saved {len(rows)} records to {args.output}")


if __name__ == "__main__":
    main()
