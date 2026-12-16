#!/usr/bin/env python3
"""
Protocol Identification for IoT Device Traffic

Counts the protocols seen in each capture, from the link layer to the
application layer. Dissection by tshark combines port numbers with payload
signatures, and a port table covers protocols that tshark leaves undecoded.
"""

import argparse
import glob
import os
import subprocess
from collections import Counter

import pandas as pd

TCP_PORTS = {
    80: "http", 8080: "http", 443: "tls", 8443: "tls", 1883: "mqtt", 8883: "mqtt-tls",
    22: "ssh", 23: "telnet", 21: "ftp", 554: "rtsp", 8554: "rtsp", 5222: "xmpp",
    5671: "amqp", 5672: "amqp", 502: "modbus",
}
UDP_PORTS = {
    53: "dns", 67: "dhcp", 68: "dhcp", 123: "ntp", 161: "snmp", 1900: "ssdp",
    5353: "mdns", 5683: "coap", 5684: "coap-dtls", 3478: "stun", 5060: "sip",
}


def port_protocol(fields):
    """Look up the protocol registered for a TCP or UDP port"""
    for (sport, dport), table in ((fields[1:3], TCP_PORTS), (fields[3:5], UDP_PORTS)):
        if sport:
            return table.get(int(dport)) or table.get(int(sport))
    return None


def analyze_capture(pcap_file):
    """Count packets per protocol"""
    output = subprocess.run(
        ["tshark", "-n", "-r", pcap_file, "-T", "fields", "-E", "separator=|",
         "-E", "occurrence=f", "-e", "frame.protocols", "-e", "tcp.srcport",
         "-e", "tcp.dstport", "-e", "udp.srcport", "-e", "udp.dstport"],
        capture_output=True, text=True).stdout
    counts = Counter()
    for line in output.splitlines():
        fields = line.split("|")
        protocols = set(fields[0].split(":")) - {"", "ethertype", "data"}
        by_port = port_protocol(fields)
        if by_port:
            protocols.add(by_port)
        counts.update(protocols)
        counts["total_packets"] += 1
    return counts


def main():
    parser = argparse.ArgumentParser(description="Identify protocols in PCAP files")
    parser.add_argument("input", help="Directory containing PCAP files")
    parser.add_argument("--output", "-o", default="protocol_counts.csv", help="Output CSV file")
    args = parser.parse_args()

    results = {}
    for pcap_file in sorted(glob.glob(os.path.join(args.input, "*.pcap"))):
        device = os.path.basename(pcap_file)[:4].upper()
        print(f"Analyzing {os.path.basename(pcap_file)}")
        results[device] = results.get(device, Counter()) + analyze_capture(pcap_file)

    df = pd.DataFrame(results).T.fillna(0).astype(int).sort_index()
    df = df[df.sum().sort_values(ascending=False).index]
    df.to_csv(args.output, index_label="device")
    print(f"\n{len(df)} devices, saved to {args.output}")
    print((df > 0).sum().sort_values(ascending=False).head(20).rename("devices").to_string())


if __name__ == "__main__":
    main()
