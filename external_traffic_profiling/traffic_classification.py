#!/usr/bin/env python3
"""
Three-Stage External Traffic Classification

Stage 1 identifies protocols from port numbers and payload signatures (layer1).
Stage 2 applies Shannon entropy to the remaining payloads (layer2).
Stage 3 examines the behavior of medium-entropy traffic (layer3).
Packets that stay unresolved are reported separately (layer4).
"""

import os
import sys
import re
import pandas as pd
import numpy as np
from scapy.all import rdpcap, Ether, IP, TCP, UDP, Raw, ARP, ICMP, IPv6
from collections import defaultdict
import csv
from datetime import datetime


# Bits per byte; dividing by 8 gives the normalized thresholds 0.86 and 0.55
HIGH_ENTROPY_THRESHOLD = 6.9
LOW_ENTROPY_THRESHOLD = 4.4

KNOWN_PROTOCOLS = {
    'HTTP': [80, 8080],
    'HTTPS': [443, 8443],
    'MQTT': [1883],
    'MQTT-TLS': [8883],
    'CoAP': [5683, 5684],
    'SSH': [22],
    'DNS': [53],
    'DHCP': [67, 68],
    'SSDP': [1900]
}

def device_name(fn):
    m = re.match(r'([A-Z]{2}\d{2})', os.path.basename(fn).upper())
    return m.group(1) if m else "Unknown"

def entropy(buf: bytes) -> float:
    if not buf: return 0.0
    freq = np.bincount(np.frombuffer(buf, dtype=np.uint8), minlength=256)
    p = freq[freq > 0] / len(buf)
    return -(p * np.log2(p)).sum()

def is_broadcast(pkt):
    if Ether in pkt and pkt[Ether].dst.startswith('ff:ff:ff:ff:ff:ff'):
        return True
    if IP in pkt and pkt[IP].dst.endswith('.255'):
        return True
    return False

def is_multicast(pkt):
    if IP in pkt:
        first_oct = int(pkt[IP].dst.split('.')[0])
        return 224 <= first_oct <= 239
    return False

def get_protocol_by_port(pkt):
    if IP not in pkt:
        return None
    
    if TCP in pkt:
        sport = pkt[TCP].sport
        dport = pkt[TCP].dport
    elif UDP in pkt:
        sport = pkt[UDP].sport
        dport = pkt[UDP].dport
    else:
        return None
    
    for proto, ports in KNOWN_PROTOCOLS.items():
        if sport in ports or dport in ports:
            return proto
    return None

def get_protocol_by_features(pkt):
    if Raw not in pkt:
        return None
    
    if TCP not in pkt:
        return None
        
    payload = bytes(pkt[Raw])
    if len(payload) < 2:
        return None
    
    if len(payload) >= 2:
        control_packet_type = (payload[0] & 0xF0) >> 4
        flags = payload[0] & 0x0F
        
        if control_packet_type not in [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14]:
            return None

        if control_packet_type == 1:
            if flags != 0:
                return None
        elif control_packet_type == 2:
            if flags != 0:
                return None
        elif control_packet_type == 3:
            if flags & 0x06:
                return None
        elif control_packet_type in [4, 5, 6, 7, 8, 9, 10, 11]:
            if flags != 0:
                return None
        elif control_packet_type in [12, 13, 14]:
            if flags != 0:
                return None
        multiplier = 1
        value = 0
        i = 1
        while i < len(payload):
            encodedByte = payload[i]
            value += (encodedByte & 127) * multiplier
            multiplier *= 128
            if multiplier > 128*128*128:
                return None
            if not (encodedByte & 128):
                break
            i += 1
            
        if len(payload) < i + 1 + value:
            return None
            
        return 'MQTT'
    
    return None

def get_protocol(pkt):
    protocol = get_protocol_by_port(pkt)
    if protocol:
        return protocol
    
    protocol = get_protocol_by_features(pkt)
    if protocol:
        return protocol
    
    return None

def get_link_layer_protocol(pkt):
    if ARP in pkt:
        return 'ARP'
    elif IPv6 in pkt:
        return 'IPv6'
    elif IP in pkt:
        if ICMP in pkt:
            return 'ICMP'
        return 'IPv4'
    return None

def analyze_transport_layer(pkt):
    if IP not in pkt:
        return None
    
    features = {
        'protocol': None,
        'packet_size': len(pkt),
        'port_range': None,
        'flow_pattern': None,
        'flags': None
    }
    
    if TCP in pkt:
        features['protocol'] = 'TCP'
        sport = pkt[TCP].sport
        dport = pkt[TCP].dport

        flags = pkt[TCP].flags
        flag_names = []
        if flags & 0x02:
            flag_names.append('SYN')
        if flags & 0x01:
            flag_names.append('FIN')
        if flags & 0x10:
            flag_names.append('ACK')
        if flags & 0x04:
            flag_names.append('RST')
        if flags & 0x08:
            flag_names.append('PSH')
        if flags & 0x20:
            flag_names.append('URG')
        features['flags'] = '+'.join(flag_names) if flag_names else 'None'
        
        if 'SYN' in flag_names:
            features['flow_pattern'] = 'connection_setup'
        elif 'FIN' in flag_names or 'RST' in flag_names:
            features['flow_pattern'] = 'connection_teardown'
        elif 'ACK' in flag_names:
            features['flow_pattern'] = 'data_transfer'
            
    elif UDP in pkt:
        features['protocol'] = 'UDP'
        sport = pkt[UDP].sport
        dport = pkt[UDP].dport
        features['flags'] = 'N/A'
            
    if 'sport' in locals():
        if sport < 1024 or dport < 1024:
            features['port_range'] = 'well_known'
            if sport < 1024:
                features['server_port'] = sport
            else:
                features['server_port'] = dport
        elif sport < 49152 or dport < 49152:
            features['port_range'] = 'registered'
        else:
            features['port_range'] = 'dynamic'
    
    return features

def analyze_pcap(path):
    try:
        pkts = rdpcap(path)
    except Exception as e:
        print(f"[!] Error reading {path}: {e}")
        return None

    stats = {
        'device': device_name(path),
        'total_packets': len(pkts),
        'link_layer': defaultdict(int),
        'transport': {
            'TCP': defaultdict(int),
            'UDP': defaultdict(int),
            'details': defaultdict(list)
        },
        'layer1': defaultdict(int),
        'layer2': defaultdict(int),
        'layer3': defaultdict(int),
        'layer4': defaultdict(int),
        'flow_stats': defaultdict(lambda: {
            'packets': 0,
            'bytes': 0,
            'start_time': None,
            'end_time': None,
            'protocols': set()
        })
    }

    for pkt in pkts:
        pkt_time = float(pkt.time)
        pkt_len = len(pkt)
        
        link_proto = get_link_layer_protocol(pkt)
        if link_proto:
            stats['link_layer'][link_proto] += 1

        flow_key = None
        if IP in pkt:
            if TCP in pkt:
                flow_key = f"TCP_{pkt[IP].src}:{pkt[TCP].sport}-{pkt[IP].dst}:{pkt[TCP].dport}"
            elif UDP in pkt:
                flow_key = f"UDP_{pkt[IP].src}:{pkt[UDP].sport}-{pkt[IP].dst}:{pkt[UDP].dport}"
        elif ARP in pkt:
            flow_key = f"ARP_{pkt[ARP].psrc}-{pkt[ARP].pdst}"

        if flow_key:
            if flow_key not in stats['flow_stats']:
                stats['flow_stats'][flow_key]['start_time'] = pkt_time
            stats['flow_stats'][flow_key]['packets'] += 1
            stats['flow_stats'][flow_key]['bytes'] += pkt_len
            stats['flow_stats'][flow_key]['end_time'] = pkt_time

        if IP in pkt:
            if TCP in pkt:
                stats['transport']['TCP']['total'] += 1
                flags = pkt[TCP].flags
                flag_names = []
                if flags & 0x02: flag_names.append('SYN')
                if flags & 0x01: flag_names.append('FIN')
                if flags & 0x10: flag_names.append('ACK')
                if flags & 0x04: flag_names.append('RST')
                if flags & 0x08: flag_names.append('PSH')
                if flags & 0x20: flag_names.append('URG')
                
                flag_str = '+'.join(flag_names) if flag_names else 'None'
                stats['transport']['TCP'][f'flags_{flag_str}'] += 1
                
                sport, dport = pkt[TCP].sport, pkt[TCP].dport
                if sport < 1024 or dport < 1024:
                    stats['transport']['TCP']['well_known_ports'] += 1
                elif sport < 49152 or dport < 49152:
                    stats['transport']['TCP']['registered_ports'] += 1
                else:
                    stats['transport']['TCP']['dynamic_ports'] += 1
                
                stats['transport']['details'][flow_key].append({
                    'time': pkt_time,
                    'flags': flag_str,
                    'size': pkt_len
                })
                
            elif UDP in pkt:
                stats['transport']['UDP']['total'] += 1
                sport, dport = pkt[UDP].sport, pkt[UDP].dport
                
                if sport < 1024 or dport < 1024:
                    stats['transport']['UDP']['well_known_ports'] += 1
                elif sport < 49152 or dport < 49152:
                    stats['transport']['UDP']['registered_ports'] += 1
                else:
                    stats['transport']['UDP']['dynamic_ports'] += 1
                
                if pkt_len < 100:
                    stats['transport']['UDP']['small_packets'] += 1
                else:
                    stats['transport']['UDP']['large_packets'] += 1

        proto = get_protocol(pkt)
        if proto:
            stats['layer1'][proto] += 1
            if flow_key:
                stats['flow_stats'][flow_key]['protocols'].add(proto)
            continue

        if Raw in pkt:
            ent = entropy(bytes(pkt[Raw]))
            if ent >= HIGH_ENTROPY_THRESHOLD:
                stats['layer2']['high_entropy'] += 1
            elif ent <= LOW_ENTROPY_THRESHOLD:
                stats['layer2']['low_entropy'] += 1
            else:
                if is_broadcast(pkt):
                    stats['layer3']['broadcast'] += 1
                elif is_multicast(pkt):
                    stats['layer3']['multicast'] += 1
                elif UDP in pkt and len(pkt[Raw]) < 100:
                    stats['layer3']['heartbeat'] += 1
                else:
                    stats['layer4']['unknown'] += 1
        else:
            stats['layer4']['no_payload'] += 1

    return stats

def save_results(results, output_dir):
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    os.makedirs(output_dir, exist_ok=True)

    with open(os.path.join(output_dir, f"link_layer_{timestamp}.csv"), 'w', newline='') as f:
        writer = csv.writer(f)
        writer.writerow(['Device', 'Protocol', 'Count', 'Percentage'])
        for result in results:
            total = result['total_packets']
            for proto, count in result['link_layer'].items():
                writer.writerow([
                    result['device'],
                    proto,
                    count,
                    f"{(count/total)*100:.2f}%"
                ])

    with open(os.path.join(output_dir, f"transport_layer_{timestamp}.csv"), 'w', newline='') as f:
        writer = csv.writer(f)
        writer.writerow(['Device', 'Protocol', 'Category', 'Count', 'Percentage'])
        for result in results:
            ip_packets = result['link_layer'].get('IPv4', 0) + result['link_layer'].get('IPv6', 0)
            if ip_packets > 0:
                for proto in ['TCP', 'UDP']:
                    for category, count in result['transport'][proto].items():
                        writer.writerow([
                            result['device'],
                            proto,
                            category,
                            count,
                            f"{(count/ip_packets)*100:.2f}%"
                        ])

    with open(os.path.join(output_dir, f"layer1_protocols_{timestamp}.csv"), 'w', newline='') as f:
        writer = csv.writer(f)
        writer.writerow(['Device', 'Protocol', 'Count', 'Percentage'])
        for result in results:
            total = result['total_packets']
            for proto, count in result['layer1'].items():
                writer.writerow([
                    result['device'],
                    proto,
                    count,
                    f"{(count/total)*100:.2f}%"
                ])

    with open(os.path.join(output_dir, f"layer2_entropy_{timestamp}.csv"), 'w', newline='') as f:
        writer = csv.writer(f)
        writer.writerow(['Device', 'Category', 'Count', 'Percentage'])
        for result in results:
            layer1_total = sum(result['layer1'].values())
            unidentified = result['total_packets'] - layer1_total
            if unidentified > 0:
                for cat, count in result['layer2'].items():
                    writer.writerow([
                        result['device'],
                        cat,
                        count,
                        f"{(count/unidentified)*100:.2f}%"
                    ])

    with open(os.path.join(output_dir, f"layer3_heuristic_{timestamp}.csv"), 'w', newline='') as f:
        writer = csv.writer(f)
        writer.writerow(['Device', 'Category', 'Count', 'Percentage'])
        for result in results:
            layer1_total = sum(result['layer1'].values())
            high_entropy = result['layer2'].get('high_entropy', 0)
            low_entropy = result['layer2'].get('low_entropy', 0)
            medium_entropy = result['total_packets'] - layer1_total - high_entropy - low_entropy
            if medium_entropy > 0:
                for cat, count in result['layer3'].items():
                    writer.writerow([
                        result['device'],
                        cat,
                        count,
                        f"{(count/medium_entropy)*100:.2f}%"
                    ])

    with open(os.path.join(output_dir, f"layer4_unknown_{timestamp}.csv"), 'w', newline='') as f:
        writer = csv.writer(f)
        writer.writerow(['Device', 'Category', 'Count', 'Percentage'])
        for result in results:
            layer1_total = sum(result['layer1'].values())
            layer2_total = sum(result['layer2'].values())
            layer3_total = sum(result['layer3'].values())
            remaining = result['total_packets'] - layer1_total - layer2_total - layer3_total
            if remaining > 0:
                for cat, count in result['layer4'].items():
                    writer.writerow([
                        result['device'],
                        cat,
                        count,
                        f"{(count/remaining)*100:.2f}%"
                    ])

    with open(os.path.join(output_dir, f"flow_statistics_{timestamp}.csv"), 'w', newline='') as f:
        writer = csv.writer(f)
        writer.writerow(['Device', 'Flow', 'Packets', 'Bytes', 'Duration(s)', 'Percentage'])
        for result in results:
            total_pkts = result['total_packets']
            for flow_key, flow_info in result['flow_stats'].items():
                duration = flow_info['end_time'] - flow_info['start_time'] if flow_info['end_time'] else 0
                writer.writerow([
                    result['device'],
                    flow_key,
                    flow_info['packets'],
                    flow_info['bytes'],
                    f"{duration:.2f}",
                    f"{(flow_info['packets']/total_pkts)*100:.2f}%"
                ])

    with open(os.path.join(output_dir, f"summary_{timestamp}.csv"), 'w', newline='') as f:
        writer = csv.writer(f)
        writer.writerow(['Device', 'Total Packets', 'Layer', 'Packets Analyzed', 'Percentage'])
        for result in results:
            total = result['total_packets']
            layer1_total = sum(result['layer1'].values())
            layer2_total = sum(result['layer2'].values())
            layer3_total = sum(result['layer3'].values())
            layer4_total = sum(result['layer4'].values())
            
            writer.writerow([result['device'], total, 'Link Layer', sum(result['link_layer'].values()), f"{(sum(result['link_layer'].values())/total)*100:.2f}%"])
            writer.writerow([result['device'], total, 'Layer 1 (Known Protocols)', layer1_total, f"{(layer1_total/total)*100:.2f}%"])
            writer.writerow([result['device'], total, 'Layer 2 (Entropy)', layer2_total, f"{(layer2_total/total)*100:.2f}%"])
            writer.writerow([result['device'], total, 'Layer 3 (Heuristic)', layer3_total, f"{(layer3_total/total)*100:.2f}%"])
            writer.writerow([result['device'], total, 'Layer 4 (Unknown)', layer4_total, f"{(layer4_total/total)*100:.2f}%"])

    with open(os.path.join(output_dir, f"detailed_summary_{timestamp}.csv"), 'w', newline='') as f:
        writer = csv.writer(f)
        writer.writerow(['Category', 'Subcategory', 'Details', 'Count', 'Percentage', 'Base'])
        
        for result in results:
            total_pkts = result['total_packets']
            device = result['device']
            
            writer.writerow(['Device Information', device, f'Total Packets: {total_pkts}', '', '', ''])
            writer.writerow(['', '', '', '', '', ''])
            
            writer.writerow(['Link Layer Statistics', '', '', '', '', ''])
            for proto, count in result['link_layer'].items():
                writer.writerow([
                    '',
                    proto,
                    '',
                    count,
                    f"{(count/total_pkts)*100:.2f}%",
                    'Total Packets'
                ])
            writer.writerow(['', '', '', '', '', ''])
            
            writer.writerow(['Transport Layer Statistics', '', '', '', '', ''])
            ip_pkts = result['link_layer'].get('IPv4', 0) + result['link_layer'].get('IPv6', 0)
            if ip_pkts > 0:
                for proto in ['TCP', 'UDP']:
                    for category, count in result['transport'][proto].items():
                        writer.writerow([
                            '',
                            proto,
                            category,
                            count,
                            f"{(count/ip_pkts)*100:.2f}%",
                            'IP Packets'
                        ])
            writer.writerow(['', '', '', '', '', ''])
            
            writer.writerow(['Flow Analysis', '', '', '', '', ''])
            for flow_key, flow_info in result['flow_stats'].items():
                duration = flow_info['end_time'] - flow_info['start_time'] if flow_info['end_time'] else 0
                writer.writerow([
                    '',
                    'Flow',
                    flow_key,
                    flow_info['packets'],
                    f"{(flow_info['packets']/total_pkts)*100:.2f}%",
                    f"Duration: {duration:.2f}s, Bytes: {flow_info['bytes']}"
                ])

def main():
    if len(sys.argv) > 1:
        input_path = sys.argv[1]
    else:
        input_path = "."

    pcap_files = []
    if os.path.isdir(input_path):
        for filename in sorted(os.listdir(input_path)):
            if filename.endswith('.pcap'):
                pcap_files.append(os.path.join(input_path, filename))
    elif os.path.isfile(input_path) and input_path.endswith('.pcap'):
        pcap_files = [input_path]
    else:
        print("Invalid input. Please provide either a directory or a .pcap file.")
        return

    if not pcap_files:
        print("No PCAP files found!")
        return

    results = []
    for pcap_file in pcap_files:
        print(f"Analyzing {pcap_file}...")
        result = analyze_pcap(pcap_file)
        if result:
            results.append(result)

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    output_dir = f"traffic_analysis_{timestamp}"
    save_results(results, output_dir)
    print(f"Analysis complete. Results saved to {output_dir}/")

if __name__ == "__main__":
    main() 
