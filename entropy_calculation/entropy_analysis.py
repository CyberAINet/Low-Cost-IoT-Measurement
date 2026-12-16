#!/usr/bin/env python3
"""
Entropy-Based Traffic Analysis 

This script calculates Shannon entropy for application layer payloads,
identifies protocols based on common ports, and groups entropy by session.
"""

import argparse
import math
import os
from glob import glob
from datetime import datetime
from collections import Counter, defaultdict
from typing import Dict, List

import numpy as np
import pandas as pd
import matplotlib.pyplot as plt
import seaborn as sns
from scapy.all import rdpcap, IP, TCP, UDP, ICMP, Raw


def calculate_shannon_entropy(data):
    """Calculate Shannon entropy for given byte data"""
    if not data:
        return 0
    
    counter = Counter(data)
    length = len(data)
    
    entropy = 0
    for count in counter.values():
        probability = count / length
        entropy -= probability * math.log2(probability)
    
    return entropy


def get_application_payload(packet):
    """
    Extract application layer payload from packet
    
    Returns:
        bytes: Application layer payload, or None if not available
    """
    if Raw not in packet:
        return None
        
    payload = None
    
    if TCP in packet:
        payload = bytes(packet[TCP].payload)
    elif UDP in packet:
        payload = bytes(packet[UDP].payload)
    elif ICMP in packet:
        payload = bytes(packet[ICMP].payload)
    elif Raw in packet:
        payload = bytes(packet[Raw])
    
    if not payload or len(payload) == 0:
        return None
        
    return payload


def get_protocol_info(packet) -> str:
    """Get protocol information from packet based on port numbers"""
    protocols = []
    
    if TCP in packet:
        sport, dport = packet[TCP].sport, packet[TCP].dport
        tcp_ports = {
            22: "SSH", 23: "Telnet", 25: "SMTP", 80: "HTTP",
            443: "HTTPS", 8883: "MQTT/TLS", 1883: "MQTT",
            21: "FTP", 3306: "MySQL", 27017: "MongoDB",
            6379: "Redis", 5672: "AMQP"
        }
        
        if sport in tcp_ports:
            protocols.append(tcp_ports[sport])
        elif dport in tcp_ports:
            protocols.append(tcp_ports[dport])
        else:
            protocols.append(f"TCP:{sport}->{dport}")
            
    elif UDP in packet:
        sport, dport = packet[UDP].sport, packet[UDP].dport
        udp_ports = {
            53: "DNS", 67: "DHCP", 68: "DHCP", 123: "NTP",
            161: "SNMP", 162: "SNMP", 1900: "SSDP", 5353: "mDNS",
            5683: "CoAP", 5684: "CoAPS"
        }
        
        if sport in udp_ports:
            protocols.append(udp_ports[sport])
        elif dport in udp_ports:
            protocols.append(udp_ports[dport])
        else:
            protocols.append(f"UDP:{sport}->{dport}")
            
    elif ICMP in packet:
        protocols.append("ICMP")
    
    return "+".join(protocols) if protocols else "Unknown"


def get_session_key(packet) -> str:
    """Generate session identifier"""
    if IP in packet:
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst
        
        if TCP in packet:
            return f"TCP_{src_ip}_{packet[TCP].sport}_{dst_ip}_{packet[TCP].dport}"
        elif UDP in packet:
            return f"UDP_{src_ip}_{packet[UDP].sport}_{dst_ip}_{packet[UDP].dport}"
        elif ICMP in packet:
            return f"ICMP_{src_ip}_0_{dst_ip}_0"
    
    return None


def is_likely_encrypted(protocol: str) -> bool:
    """Determine if traffic is likely encrypted based on protocol"""
    encrypted_protocols = {"HTTPS", "SSH", "TLS", "SSL"}
    return any(p in protocol for p in encrypted_protocols)


def analyze_pcap(pcap_file):
    """Analyze packets in pcap file, calculate entropy grouped by session"""
    sessions: Dict[str, List[bytes]] = defaultdict(list)
    session_protocols: Dict[str, str] = {}
    session_times: Dict[str, List[float]] = defaultdict(list)
    
    print(f"Reading pcap file: {pcap_file}")
    packets = rdpcap(pcap_file)
    print(f"Total packets read: {len(packets)}")
    
    for packet in packets:
        session_key = get_session_key(packet)
        if not session_key:
            continue
            
        payload = get_application_payload(packet)
        if payload:
            sessions[session_key].append(payload)
            session_times[session_key].append(float(packet.time))
            if session_key not in session_protocols:
                session_protocols[session_key] = get_protocol_info(packet)
    
    results = []
    for session_key, payloads in sessions.items():
        combined_payload = b"".join(payloads)
        entropy = calculate_shannon_entropy(combined_payload)
        protocol = session_protocols[session_key]
        likely_encrypted = is_likely_encrypted(protocol)
        
        results.append({
            'session': session_key,
            'protocol': protocol,
            'entropy': entropy,
            'payload_size': len(combined_payload),
            'packet_count': len(payloads),
            'likely_encrypted': likely_encrypted,
            'start_time': min(session_times[session_key]),
            'duration': max(session_times[session_key]) - min(session_times[session_key])
        })
    
    return pd.DataFrame(results)


def plot_entropy_by_protocol(df: pd.DataFrame, output_file: str):
    """Plot entropy distribution for different protocols"""
    plt.figure(figsize=(15, 8))
    sns.boxplot(x='protocol', y='entropy', data=df, hue='likely_encrypted')
    plt.title('Entropy Distribution by Protocol')
    plt.xlabel('Protocol')
    plt.ylabel('Entropy (bits)')
    plt.xticks(rotation=45)
    plt.tight_layout()
    plt.savefig(output_file, dpi=300, bbox_inches='tight')
    plt.close()


def plot_entropy_distribution(df: pd.DataFrame, output_file: str):
    """Plot comparison of entropy distribution for encrypted vs non-encrypted traffic"""
    plt.figure(figsize=(12, 6))
    sns.histplot(data=df, x='entropy', hue='likely_encrypted', bins=50, multiple="layer", alpha=0.5)
    plt.title('Entropy Distribution: Encrypted vs Non-encrypted Traffic')
    plt.xlabel('Entropy (bits)')
    plt.ylabel('Frequency')
    
    for encrypted in [True, False]:
        subset = df[df['likely_encrypted'] == encrypted]
        if not subset.empty:
            mean_entropy = subset['entropy'].mean()
            plt.axvline(mean_entropy, 
                       color='r' if encrypted else 'b',
                       linestyle='--',
                       label=f'{"Encrypted" if encrypted else "Non-encrypted"} Mean: {mean_entropy:.2f}')
    
    plt.legend()
    plt.grid(True, alpha=0.3)
    plt.savefig(output_file, dpi=300, bbox_inches='tight')
    plt.close()


def extract_device_id(filename: str) -> str:
    """Extract device ID from filename"""
    return os.path.basename(filename)[:4].upper()


def analyze_all_devices(pcap_dir: str):
    """Analyze pcap files for all devices in specified directory"""
    all_results = []
    device_dfs = {}
    
    pcap_files = sorted(glob(os.path.join(pcap_dir, "*.pcap")))
    if not pcap_files:
        print(f"Error: No pcap files found in {pcap_dir}")
        return None, None
    
    print(f"Found {len(pcap_files)} pcap files")
    
    for pcap_file in pcap_files:
        device_id = extract_device_id(pcap_file)
        print(f"\nAnalyzing device {device_id}...")
        
        df = analyze_pcap(pcap_file)
        if not df.empty:
            df['device_id'] = device_id
            df['capture'] = os.path.splitext(os.path.basename(pcap_file))[0]
            all_results.append(df)
            device_dfs[device_id] = df
    
    if not all_results:
        print("No analyzable data found!")
        return None, None
    
    combined_df = pd.concat(all_results, ignore_index=True)
    return combined_df, device_dfs


def generate_summary_statistics(combined_df: pd.DataFrame, output_dir: str):
    """Generate summary statistics with timestamped output directory"""
    timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
    result_dir = os.path.join(output_dir, f'analysis_{timestamp}')
    os.makedirs(result_dir, exist_ok=True)
    
    # Statistics by device and protocol
    device_protocol_stats = combined_df.groupby(['device_id', 'protocol']).agg({
        'session': 'count',
        'entropy': ['mean', 'std', 'min', 'max'],
        'payload_size': ['mean', 'sum'],
        'packet_count': 'sum',
        'likely_encrypted': 'mean'
    }).round(4)
    
    # Statistics by device
    device_stats = combined_df.groupby('device_id').agg({
        'session': 'count',
        'entropy': ['mean', 'std'],
        'payload_size': 'sum',
        'packet_count': 'sum',
        'likely_encrypted': 'mean'
    }).round(4)
    
    # Statistics by protocol
    protocol_stats = combined_df.groupby('protocol').agg({
        'session': 'count',
        'entropy': ['mean', 'std'],
        'payload_size': 'sum',
        'packet_count': 'sum',
        'likely_encrypted': 'mean'
    }).round(4)
    
    # Save statistics
    device_protocol_stats.to_csv(os.path.join(result_dir, 'device_protocol_stats.csv'))
    device_stats.to_csv(os.path.join(result_dir, 'device_stats.csv'))
    protocol_stats.to_csv(os.path.join(result_dir, 'protocol_stats.csv'))
    combined_df.to_csv(os.path.join(result_dir, 'raw_data.csv'), index=False)
    
    # Generate device comparison plot
    plt.figure(figsize=(15, 8))
    sns.boxplot(x='device_id', y='entropy', hue='likely_encrypted', data=combined_df)
    plt.title('Entropy Distribution by Device')
    plt.xlabel('Device ID')
    plt.ylabel('Entropy (bits)')
    plt.xticks(rotation=45)
    plt.tight_layout()
    plt.savefig(os.path.join(result_dir, 'device_entropy_comparison.png'), dpi=300)
    plt.close()
    
    # Generate protocol entropy heatmap
    pivot_table = combined_df.pivot_table(
        values='entropy',
        index='device_id',
        columns='protocol',
        aggfunc='mean'
    )
    
    plt.figure(figsize=(12, 8))
    sns.heatmap(pivot_table, annot=True, fmt='.2f', cmap='YlOrRd')
    plt.title('Mean Entropy by Device and Protocol')
    plt.tight_layout()
    plt.savefig(os.path.join(result_dir, 'protocol_entropy_heatmap.png'), dpi=300)
    plt.close()
    
    # Generate README file
    with open(os.path.join(result_dir, 'README.txt'), 'w') as f:
        f.write(f"Analysis Time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
        f.write(f"Number of Devices Analyzed: {len(combined_df['device_id'].unique())}\n")
        f.write(f"Total Sessions: {len(combined_df)}\n")
        f.write(f"Identified Protocols: {', '.join(combined_df['protocol'].unique())}\n")
        f.write("\nFile Descriptions:\n")
        f.write("1. device_protocol_stats.csv: Detailed statistics by device and protocol\n")
        f.write("2. device_stats.csv: Overall statistics by device\n")
        f.write("3. protocol_stats.csv: Statistics by protocol\n")
        f.write("4. raw_data.csv: Raw analysis data\n")
        f.write("5. device_entropy_comparison.png: Device entropy distribution comparison\n")
        f.write("6. protocol_entropy_heatmap.png: Protocol entropy heatmap\n")
    
    return result_dir


def main():
    parser = argparse.ArgumentParser(description="Calculate per-session payload entropy")
    parser.add_argument("input", help="Directory containing PCAP files")
    parser.add_argument("--output", "-o", default="entropy_results", help="Output directory")
    args = parser.parse_args()
    
    print("Starting analysis of all device data...")
    combined_df, device_dfs = analyze_all_devices(args.input)
    
    if combined_df is None:
        return
    
    summary_dir = generate_summary_statistics(combined_df, args.output)
    
    print(f"\nSummary analysis results saved in: {summary_dir}")
    print("\nSession count by device:")
    print(combined_df.groupby('device_id')['session'].count())
    
    print("\nMean entropy by device:")
    print(combined_df.groupby('device_id')['entropy'].mean().round(4))
    
    print("\nEncrypted traffic ratio by device:")
    print(combined_df.groupby('device_id')['likely_encrypted'].mean().round(4))


if __name__ == "__main__":
    main()
