#!/usr/bin/env python3
"""
Broadcast Analysis

This script analyzes local network broadcast traffic in PCAP files,
identifies broadcast protocols, tracks broadcasting devices,
and generates hourly activity timelines.
"""

import argparse
import time
import ipaddress
from collections import Counter, defaultdict

import pandas as pd
from scapy.all import PcapReader, Ether, IP, UDP, TCP, ARP, ICMP
from scapy.layers.dhcp import DHCP
from scapy.layers.l2 import CookedLinux
from scapy.layers.dns import DNS


def is_broadcast(pkt):
    """Determine if a packet is broadcast"""
    # MAC layer broadcast
    if pkt.haslayer(Ether) and pkt[Ether].dst == "ff:ff:ff:ff:ff:ff":
        return True
    
    # Packet type of a Linux cooked capture (1 = broadcast, 2 = multicast)
    if pkt.haslayer(CookedLinux) and pkt[CookedLinux].pkttype in (1, 2):
        return True
    
    # IP layer broadcast
    if pkt.haslayer(IP):
        ip_dst = pkt[IP].dst
        try:
            if ipaddress.ip_address(ip_dst).is_multicast:
                return True
            if ip_dst.endswith(".255") or ip_dst == "255.255.255.255":
                return True
        except ValueError:
            pass
    
    # ARP broadcast
    if pkt.haslayer(ARP) and pkt[ARP].pdst.endswith(".255"):
        return True
        
    return False


def source_address(pkt):
    """Return the hardware address, or the source IP if the capture lacks one"""
    if pkt.haslayer(Ether):
        return pkt[Ether].src
    if pkt.haslayer(CookedLinux) and pkt[CookedLinux].lladdrlen == 6:
        return pkt[CookedLinux].src[:6].hex(":")
    return pkt[IP].src if pkt.haslayer(IP) else None


def identify_protocol(pkt):
    """Identify packet protocol type"""
    if pkt.haslayer(DHCP):
        return "DHCP"
    elif pkt.haslayer(ARP):
        return "ARP"
    elif pkt.haslayer(DNS):
        return "mDNS/DNS" if pkt.haslayer(UDP) and pkt[UDP].dport == 5353 else "DNS"
    elif pkt.haslayer(UDP) and pkt[UDP].dport == 1900:
        return "SSDP"
    elif pkt.haslayer(UDP) and pkt[UDP].dport == 67:
        return "BOOTP/DHCP"
    elif pkt.haslayer(UDP) and pkt[UDP].dport == 138:
        return "NetBIOS"
    elif pkt.haslayer(UDP) and pkt[UDP].dport == 5355:
        return "LLMNR"
    elif pkt.haslayer(ICMP):
        return "ICMP"
    elif pkt.haslayer(UDP):
        return f"UDP/{pkt[UDP].dport}"
    elif pkt.haslayer(TCP):
        return f"TCP/{pkt[TCP].dport}"
    else:
        return "Other"


def analyze_broadcast_traffic(pcap_files, output_prefix):
    """Analyze broadcast traffic in PCAP file"""
    print(f"Reading {len(pcap_files)} PCAP file(s)")
    start_time = time.time()
    total_packets = 0
    
    # Initialize data structures
    broadcast_packets = []
    broadcast_protocols = Counter()
    devices_broadcasting = defaultdict(Counter)
    broadcast_timeline = defaultdict(Counter)
    
    print("Analyzing broadcast packets...")
    for i, pkt in enumerate(pkt for path in pcap_files for pkt in PcapReader(path)):
        total_packets = i + 1
        if i % 100000 == 0:
            print(f"Processed {i} packets...")
        
        if is_broadcast(pkt):
            timestamp = float(pkt.time)
            formatted_time = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(timestamp))
            hour = time.strftime("%H", time.localtime(timestamp))
            
            protocol = identify_protocol(pkt)
            broadcast_protocols[protocol] += 1
            
            src_mac = source_address(pkt)
            if src_mac:
                devices_broadcasting[src_mac][protocol] += 1
            
            broadcast_timeline[hour][protocol] += 1
            
            packet_info = {
                'timestamp': timestamp,
                'formatted_time': formatted_time,
                'protocol': protocol,
                'src_mac': src_mac,
                'dst_mac': pkt[Ether].dst if pkt.haslayer(Ether) else None,
                'src_ip': pkt[IP].src if pkt.haslayer(IP) else None,
                'dst_ip': pkt[IP].dst if pkt.haslayer(IP) else None,
                'size': len(pkt)
            }
            
            # Add protocol-specific info
            if pkt.haslayer(ARP):
                packet_info['arp_op'] = pkt[ARP].op
                packet_info['arp_psrc'] = pkt[ARP].psrc
                packet_info['arp_pdst'] = pkt[ARP].pdst
            
            if pkt.haslayer(UDP):
                packet_info['udp_sport'] = pkt[UDP].sport
                packet_info['udp_dport'] = pkt[UDP].dport
            
            broadcast_packets.append(packet_info)
    
    if not broadcast_packets:
        print("No broadcast packets found")
        return
    
    # Generate device activity data
    device_activity = []
    for mac, protocol_counts in devices_broadcasting.items():
        total_broadcasts = sum(protocol_counts.values())
        top_protocols = protocol_counts.most_common(3)
        
        device_info = {
            'source': mac,
            'total_broadcasts': total_broadcasts,
            'top_protocol_1': top_protocols[0][0] if len(top_protocols) > 0 else None,
            'top_protocol_1_count': top_protocols[0][1] if len(top_protocols) > 0 else 0,
            'top_protocol_2': top_protocols[1][0] if len(top_protocols) > 1 else None,
            'top_protocol_2_count': top_protocols[1][1] if len(top_protocols) > 1 else 0,
            'top_protocol_3': top_protocols[2][0] if len(top_protocols) > 2 else None,
            'top_protocol_3_count': top_protocols[2][1] if len(top_protocols) > 2 else 0
        }
        device_activity.append(device_info)
    
    # Generate protocol distribution data
    protocol_distribution = []
    for protocol, count in broadcast_protocols.most_common():
        protocol_distribution.append({
            'protocol': protocol,
            'count': count,
            'percentage': count / len(broadcast_packets) * 100 if broadcast_packets else 0
        })
    
    # Generate hourly distribution data
    hourly_distribution = []
    for hour in sorted(broadcast_timeline.keys()):
        for protocol, count in broadcast_timeline[hour].items():
            hourly_distribution.append({
                'hour': hour,
                'protocol': protocol,
                'count': count
            })
    
    # Save to CSV files
    print("Saving analysis results to CSV files...")
    
    df_packets = pd.DataFrame(broadcast_packets)
    df_packets.to_csv(f"{output_prefix}_broadcast_packets.csv", index=False)
    print(f"Saved broadcast packets to {output_prefix}_broadcast_packets.csv")
    
    df_devices = pd.DataFrame(device_activity)
    df_devices = df_devices.sort_values(by='total_broadcasts', ascending=False)
    df_devices.to_csv(f"{output_prefix}_device_activity.csv", index=False)
    print(f"Saved device activity to {output_prefix}_device_activity.csv")
    
    df_protocols = pd.DataFrame(protocol_distribution)
    df_protocols.to_csv(f"{output_prefix}_protocol_distribution.csv", index=False)
    print(f"Saved protocol distribution to {output_prefix}_protocol_distribution.csv")
    
    df_hourly = pd.DataFrame(hourly_distribution)
    df_hourly.to_csv(f"{output_prefix}_hourly_distribution.csv", index=False)
    print(f"Saved hourly distribution to {output_prefix}_hourly_distribution.csv")
    
    # Generate text report
    with open(f"{output_prefix}_broadcast_report.txt", "w") as f:
        f.write("=== Broadcast Traffic Analysis Report ===\n\n")
        
        f.write(f"Total packets: {total_packets}\n")
        f.write(f"Broadcast packets: {len(broadcast_packets)} ({len(broadcast_packets)/total_packets*100:.2f}%)\n\n")
        
        f.write("Broadcast Protocol Distribution:\n")
        for protocol, count in broadcast_protocols.most_common():
            f.write(f"  {protocol}: {count} ({count/len(broadcast_packets)*100:.2f}%)\n")
        
        f.write("\nMost Active Broadcasting Devices (Top 20):\n")
        for mac, protocols in sorted(devices_broadcasting.items(), 
                                    key=lambda x: sum(x[1].values()), 
                                    reverse=True)[:20]:
            f.write(f"  {mac}: {sum(protocols.values())} broadcast packets\n")
            for protocol, count in protocols.most_common(3):
                f.write(f"    - {protocol}: {count}\n")
        
        f.write("\nHourly Broadcast Distribution:\n")
        for hour in sorted(broadcast_timeline.keys()):
            total = sum(broadcast_timeline[hour].values())
            f.write(f"  {hour}:00: {total} broadcast packets\n")
            for protocol, count in broadcast_timeline[hour].most_common(3):
                f.write(f"    - {protocol}: {count}\n")
    
    print(f"Processed {total_packets} packets in {time.time() - start_time:.0f} seconds")
    print(f"Analysis complete! Report saved to {output_prefix}_*")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Analyze broadcast traffic in PCAP files")
    parser.add_argument("pcap_files", nargs="+", help="One or more PCAP files of the same capture")
    parser.add_argument("--output", "-o", default="broadcast_analysis", help="Output file prefix")
    args = parser.parse_args()
    
    analyze_broadcast_traffic(args.pcap_files, args.output)
