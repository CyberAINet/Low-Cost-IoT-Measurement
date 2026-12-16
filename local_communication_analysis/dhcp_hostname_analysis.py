#!/usr/bin/env python3
"""
DHCP Hostname Analysis

This script analyzes DHCP packets for the presence of Host Name option (Option 12),
extracting and reporting device hostnames if present.
"""

import argparse
import time

import pandas as pd
from scapy.all import PcapReader, IP
from scapy.layers.dhcp import DHCP, BOOTP


def extract_hostname(options):
    """Extract Option 12 (Host Name) from DHCP options"""
    for opt in options:
        if isinstance(opt, tuple) and opt[0] == 'hostname':
            return opt[1].decode('utf-8', errors='replace') if isinstance(opt[1], bytes) else opt[1]
    return None


def analyze_dhcp_hostnames(pcap_files, output_prefix):
    """Analyze DHCP packets for hostname information"""
    print(f"Reading {len(pcap_files)} PCAP file(s)")
    total_packets = 0

    results = []
    dhcp_count = 0
    
    for i, pkt in enumerate(pkt for path in pcap_files for pkt in PcapReader(path)):
        total_packets = i + 1
        if not pkt.haslayer(DHCP):
            continue
        
        dhcp_count += 1
        timestamp = float(pkt.time)
        formatted_time = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(timestamp))
        mac = pkt[BOOTP].chaddr[:6].hex(":") if pkt.haslayer(BOOTP) else None
        ip = pkt[IP].src if pkt.haslayer(IP) else None
        
        options = pkt[DHCP].options
        hostname = extract_hostname(options)
        has_hostname = hostname is not None
        
        # Get message type
        message_type = None
        for opt in options:
            if isinstance(opt, tuple) and opt[0] == 'message-type':
                message_type = opt[1]
                break
        
        results.append({
            'timestamp': timestamp,
            'formatted_time': formatted_time,
            'client_mac': mac,
            'src_ip': ip,
            'has_hostname': has_hostname,
            'hostname': hostname if has_hostname else '',
            'dhcp_message_type': message_type
        })
        
        if i % 100000 == 0 and i > 0:
            print(f"Processed {i} packets...")

    df = pd.DataFrame(results)
    output_file = f"{output_prefix}_dhcp_hostname.csv"
    df.to_csv(output_file, index=False)
    
    print(f"\nAnalysis complete. Results saved to {output_file}")
    print(f"Total DHCP packets: {dhcp_count}")
    print(f"Packets with hostname: {df['has_hostname'].sum()} ({df['has_hostname'].sum()/len(df)*100:.1f}%)")
    
    # Print unique hostnames found
    if df['has_hostname'].sum() > 0:
        print("\nUnique hostnames found:")
        unique_hostnames = df[df['has_hostname']]['hostname'].unique()
        for hostname in unique_hostnames:
            count = len(df[df['hostname'] == hostname])
            print(f"  {hostname}: {count} occurrences")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Analyze DHCP packets for hostname (Option 12)")
    parser.add_argument("pcap_files", nargs="+", help="One or more PCAP files of the same capture")
    parser.add_argument("--output", "-o", default="dhcp_hostname_analysis", help="Output file prefix")
    args = parser.parse_args()
    
    analyze_dhcp_hostnames(args.pcap_files, args.output)
