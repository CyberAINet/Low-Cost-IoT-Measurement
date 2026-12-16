#!/usr/bin/env python3
"""
DHCP Behavior Analysis

This script analyzes DHCP behavior in PCAP files, extracting:
- DHCP message types
- Requested options
- Lease times
- IP assignments
- Renewal intervals
"""

import argparse
import time
from collections import defaultdict, Counter

import pandas as pd
from scapy.all import PcapReader, Ether, IP, UDP
from scapy.layers.dhcp import DHCP, BOOTP


# DHCP message types
DHCP_MESSAGE_TYPES = {
    1: "DISCOVER",
    2: "OFFER",
    3: "REQUEST",
    4: "DECLINE",
    5: "ACK",
    6: "NAK",
    7: "RELEASE",
    8: "INFORM"
}


def extract_dhcp_options(pkt):
    """Extract options from DHCP packet"""
    options = {}
    if pkt.haslayer(DHCP):
        for opt in pkt[DHCP].options:
            if isinstance(opt, tuple) and len(opt) >= 2:
                options[opt[0]] = opt[1]
    return options


def get_dhcp_message_type(options):
    """Get DHCP message type"""
    if 'message-type' in options and options['message-type'] in DHCP_MESSAGE_TYPES:
        return DHCP_MESSAGE_TYPES[options['message-type']]
    return "UNKNOWN"


def get_requested_options(options):
    """Get requested DHCP options"""
    if 'param_req_list' in options:
        return options['param_req_list']
    return []


def get_lease_time(options):
    """Get lease time"""
    if 'lease_time' in options:
        return options['lease_time']
    return None


def analyze_dhcp_behavior(pcap_files, output_prefix):
    """Analyze DHCP behavior in PCAP file"""
    print(f"Reading {len(pcap_files)} PCAP file(s)")
    start_time = time.time()
    total_packets = 0
    
    # Initialize data structures
    dhcp_packets = []
    device_dhcp_activity = defaultdict(list)
    dhcp_message_types = Counter()
    requested_options_counter = Counter()
    lease_times = []
    ip_assignments = defaultdict(list)
    renewal_intervals = defaultdict(list)
    
    print("Analyzing DHCP packets...")
    for i, pkt in enumerate(pkt for path in pcap_files for pkt in PcapReader(path)):
        total_packets = i + 1
        if i % 100000 == 0:
            print(f"Processed {i} packets...")
        
        if pkt.haslayer(DHCP):
            timestamp = float(pkt.time)
            formatted_time = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(timestamp))
            
            # Extract MAC address
            client_mac = pkt[Ether].src if pkt.haslayer(Ether) else None
            if pkt.haslayer(BOOTP):
                client_mac_bootp = pkt[BOOTP].chaddr[:6].hex(":")
                if client_mac is None or client_mac == "00:00:00:00:00:00":
                    client_mac = client_mac_bootp
            
            # Extract DHCP options
            options = extract_dhcp_options(pkt)
            message_type = get_dhcp_message_type(options)
            dhcp_message_types[message_type] += 1
            
            # Record requested options
            if message_type in ["DISCOVER", "REQUEST"]:
                req_options = get_requested_options(options)
                for opt in req_options:
                    requested_options_counter[opt] += 1
            
            # Record lease time
            lease_time = get_lease_time(options)
            if lease_time is not None:
                lease_times.append(lease_time)
            
            # Record IP assignment
            if message_type == "ACK" and pkt.haslayer(BOOTP):
                assigned_ip = pkt[BOOTP].yiaddr
                if assigned_ip != "0.0.0.0":
                    ip_assignments[client_mac].append((timestamp, assigned_ip))
            
            # Save DHCP packet info
            dhcp_info = {
                'timestamp': timestamp,
                'formatted_time': formatted_time,
                'client_mac': client_mac,
                'message_type': message_type,
                'src_ip': pkt[IP].src if pkt.haslayer(IP) else None,
                'dst_ip': pkt[IP].dst if pkt.haslayer(IP) else None,
                'size': len(pkt)
            }
            
            # Add DHCP options to info
            for opt_name, opt_value in options.items():
                if isinstance(opt_value, bytes):
                    try:
                        opt_value = opt_value.decode('utf-8')
                    except UnicodeDecodeError:
                        opt_value = str(opt_value)
                dhcp_info[f'option_{opt_name}'] = opt_value
            
            dhcp_packets.append(dhcp_info)
            device_dhcp_activity[client_mac].append(dhcp_info)
    
    # Calculate renewal intervals
    print("Calculating DHCP renewal intervals...")
    renewal_data = []
    for mac, activities in device_dhcp_activity.items():
        activities.sort(key=lambda x: x['timestamp'])
        
        request_times = [act['timestamp'] for act in activities if act['message_type'] == "REQUEST"]
        
        if len(request_times) > 1:
            for i in range(1, len(request_times)):
                interval = request_times[i] - request_times[i-1]
                # Only consider reasonable renewal intervals (1 minute to 24 hours)
                if 60 <= interval <= 86400:
                    renewal_intervals[mac].append(interval)
                    renewal_data.append({
                        'client_mac': mac,
                        'previous_request': time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(request_times[i-1])),
                        'current_request': time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(request_times[i])),
                        'interval_seconds': interval,
                        'interval_hours': interval / 3600
                    })
    
    # Generate IP assignment data
    ip_assignment_data = []
    for mac, assignments in ip_assignments.items():
        for timestamp, ip in assignments:
            ip_assignment_data.append({
                'client_mac': mac,
                'timestamp': time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(timestamp)),
                'assigned_ip': ip
            })
    
    # Generate DHCP option request data
    option_request_data = []
    for opt, count in requested_options_counter.most_common():
        option_request_data.append({
            'option_code': opt,
            'request_count': count
        })
    
    # Generate device activity data
    activity_data = []
    for mac, activities in device_dhcp_activity.items():
        message_counts = Counter(act['message_type'] for act in activities)
        activity_data.append({
            'client_mac': mac,
            'total_packets': len(activities),
            'discover_count': message_counts.get("DISCOVER", 0),
            'request_count': message_counts.get("REQUEST", 0),
            'ack_count': message_counts.get("ACK", 0),
            'other_count': sum(count for msg_type, count in message_counts.items() 
                              if msg_type not in ["DISCOVER", "REQUEST", "ACK"])
        })
    
    # Save to CSV files
    print("Saving analysis results to CSV files...")
    
    df_packets = pd.DataFrame(dhcp_packets)
    df_packets.to_csv(f"{output_prefix}_dhcp_packets.csv", index=False)
    print(f"Saved DHCP packets to {output_prefix}_dhcp_packets.csv")
    
    if renewal_data:
        df_renewal = pd.DataFrame(renewal_data)
        df_renewal.to_csv(f"{output_prefix}_renewal_intervals.csv", index=False)
        print(f"Saved renewal intervals to {output_prefix}_renewal_intervals.csv")
    
    if ip_assignment_data:
        df_ip = pd.DataFrame(ip_assignment_data)
        df_ip.to_csv(f"{output_prefix}_ip_assignments.csv", index=False)
        print(f"Saved IP assignments to {output_prefix}_ip_assignments.csv")
    
    df_options = pd.DataFrame(option_request_data)
    df_options.to_csv(f"{output_prefix}_requested_options.csv", index=False)
    print(f"Saved requested options to {output_prefix}_requested_options.csv")
    
    df_activity = pd.DataFrame(activity_data)
    df_activity.to_csv(f"{output_prefix}_device_activity.csv", index=False)
    print(f"Saved device activity to {output_prefix}_device_activity.csv")
    
    # Generate text report
    with open(f"{output_prefix}_dhcp_report.txt", "w") as f:
        f.write("=== DHCP Behavior Analysis Report ===\n\n")
        
        f.write(f"Total packets: {total_packets}\n")
        f.write(f"DHCP packets: {len(dhcp_packets)} ({len(dhcp_packets)/total_packets*100:.2f}%)\n\n")
        
        f.write("DHCP Message Type Distribution:\n")
        for msg_type, count in dhcp_message_types.most_common():
            f.write(f"  {msg_type}: {count} ({count/len(dhcp_packets)*100:.2f}%)\n")
        
        f.write("\nDHCP Active Devices (Top 20):\n")
        for mac, count in sorted([(mac, len(acts)) for mac, acts in device_dhcp_activity.items()], 
                                key=lambda x: x[1], reverse=True)[:20]:
            f.write(f"  {mac}: {count} DHCP packets\n")
        
        if lease_times:
            avg_lease = sum(lease_times) / len(lease_times) / 3600
            f.write(f"\nAverage lease time: {avg_lease:.2f} hours\n")
        
        all_intervals = []
        for intervals in renewal_intervals.values():
            all_intervals.extend(intervals)
            
        if all_intervals:
            avg_renewal = sum(all_intervals) / len(all_intervals) / 3600
            f.write(f"Average renewal interval: {avg_renewal:.2f} hours\n")
        
        f.write("\nMost Requested DHCP Options:\n")
        for opt, count in requested_options_counter.most_common(10):
            f.write(f"  Option {opt}: {count} times\n")
        
        f.write("\nIP Address Assignment Anomalies:\n")
        for mac, assignments in ip_assignments.items():
            if len(assignments) > 1:
                unique_ips = set(ip for _, ip in assignments)
                if len(unique_ips) > 1:
                    f.write(f"  {mac} received {len(unique_ips)} different IP addresses:\n")
                    for timestamp, ip in assignments:
                        time_str = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(timestamp))
                        f.write(f"    - {time_str}: {ip}\n")
        
        f.write("\nDHCP Server Behavior:\n")
        dhcp_servers = Counter()
        for pkt in dhcp_packets:
            if pkt['message_type'] in ["OFFER", "ACK"] and pkt['src_ip']:
                dhcp_servers[pkt['src_ip']] += 1
        
        for server, count in dhcp_servers.most_common():
            f.write(f"  {server}: {count} responses\n")
    
    print(f"Processed {total_packets} packets in {time.time() - start_time:.0f} seconds")
    print(f"Analysis complete! Report saved to {output_prefix}_*")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Analyze DHCP behavior in PCAP files")
    parser.add_argument("pcap_files", nargs="+", help="One or more PCAP files of the same capture")
    parser.add_argument("--output", "-o", default="dhcp_analysis", help="Output file prefix")
    args = parser.parse_args()
    
    analyze_dhcp_behavior(args.pcap_files, args.output)
