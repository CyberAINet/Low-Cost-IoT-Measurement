#!/usr/bin/env python3
"""
Setup Behavior Analysis 

This script analyzes network traffic captured during device setup phase to identify:
1. Sensitive information exposure in plaintext (Device IDs, tokens, credentials, etc.)
2. Protocol usage (HTTP/HTTPS/MQTT etc.)
3. Communication endpoints

Keyword matches are candidates and need manual review.
"""

import os
import sys
import re
import json
import csv
import argparse
from datetime import datetime
from collections import defaultdict, Counter
from typing import Dict, List, Optional, Tuple

try:
    from scapy.all import rdpcap, IP, TCP, UDP, Raw, Ether
except ImportError:
    print("Please install scapy: pip install scapy")
    sys.exit(1)

import pandas as pd


# Sensitive information keywords based on paper methodology
SENSITIVE_KEYWORDS = {
    'device_id': [
        'device_id', 'deviceid', 'dev_id', 'devid', 'uuid', 'uid',
        'sn', 'serial', 'serialnumber', 'serial_number', 'id'
    ],
    'device_key': [
        'device_key', 'devicekey', 'dev_key', 'devkey', 'local_key',
        'localkey', 'secret', 'secret_key'
    ],
    'user_token': [
        'token', 'user_token', 'usertoken', 'access_token', 'accesstoken',
        'auth_token', 'authtoken', 'session_token', 'sessiontoken',
        'bearer', 'jwt'
    ],
    'account_credentials': [
        'password', 'passwd', 'pwd', 'credential', 'credentials',
        'username', 'user_name', 'account', 'login', 'email'
    ],
    'wifi_credentials': [
        'ssid', 'wifi_password', 'wifi_pwd', 'wifipassword', 'wifipwd',
        'wifi_key', 'network_password', 'psk'
    ],
    'device_type': [
        'device_type', 'devicetype', 'dev_type', 'devtype', 'type',
        'model', 'device_model', 'devicemodel', 'product_id', 'productid'
    ],
    'firmware_version': [
        'firmware', 'fw_version', 'fwversion', 'version', 'fw_ver',
        'fwver', 'software_version', 'swversion', 'sw_ver'
    ],
    'hardware_info': [
        'hardware', 'hw_version', 'hwversion', 'hwcode', 'hw_code',
        'hardware_code', 'mac', 'mac_address', 'macaddr'
    ],
    'sdk_info': [
        'sdk', 'sdk_version', 'sdkversion', 'sdk_ver', 'sdkver',
        'client_id', 'clientid', 'app_id', 'appid'
    ],
    'odm_info': [
        'odm', 'oem', 'manufacturer', 'vendor', 'brand'
    ]
}

# Protocol ports for identification
PROTOCOL_PORTS = {
    80: 'HTTP',
    443: 'HTTPS',
    8080: 'HTTP',
    8443: 'HTTPS',
    1883: 'MQTT',
    8883: 'MQTTS',
    5683: 'CoAP',
    5684: 'CoAPS',
    53: 'DNS',
    67: 'DHCP',
    68: 'DHCP'
}


def calculate_printable_ratio(data: bytes) -> float:
    """Calculate ratio of printable characters in data"""
    if not data:
        return 0.0
    printable = sum(1 for byte in data if 32 <= byte <= 126 or byte in (9, 10, 13))
    return printable / len(data)


def is_plaintext(data: bytes, min_ratio: float = 0.7) -> bool:
    """Check if data appears to be human-readable plaintext"""
    if len(data) < 4:
        return False
    return calculate_printable_ratio(data) >= min_ratio


def extract_sensitive_info(payload: str) -> Dict[str, List[str]]:
    """
    Extract sensitive information from payload using keyword matching
    
    Args:
        payload: String payload to analyze
        
    Returns:
        Dictionary mapping sensitive info types to found values
    """
    found_info = defaultdict(list)
    payload_lower = payload.lower()
    
    for category, keywords in SENSITIVE_KEYWORDS.items():
        for keyword in keywords:
            # Pattern 1: key=value or key:value
            pattern1 = rf'(?<![a-z0-9_-])["\']?{keyword}["\']?\s*[=:]\s*["\']?([^"\'&\s,}}\]]+)'
            matches = re.findall(pattern1, payload_lower, re.IGNORECASE)
            for match in matches:
                if match and len(match) > 1 and match not in found_info[category]:
                    found_info[category].append(match)
            
            # Pattern 2: JSON format "key": "value"
            pattern2 = rf'"{keyword}"\s*:\s*"([^"]+)"'
            matches = re.findall(pattern2, payload, re.IGNORECASE)
            for match in matches:
                if match and len(match) > 1 and match not in found_info[category]:
                    found_info[category].append(match)
            
            # Pattern 3: JSON format "key": value (number)
            pattern3 = rf'"{keyword}"\s*:\s*(\d+)'
            matches = re.findall(pattern3, payload, re.IGNORECASE)
            for match in matches:
                if match and match not in found_info[category]:
                    found_info[category].append(match)
    
    return dict(found_info)


def identify_protocol(pkt, src_port: int, dst_port: int) -> str:
    """Identify protocol based on port and payload analysis"""
    # Check standard ports
    if dst_port in PROTOCOL_PORTS:
        return PROTOCOL_PORTS[dst_port]
    if src_port in PROTOCOL_PORTS:
        return PROTOCOL_PORTS[src_port]
    
    # Check payload for HTTP signatures
    if pkt.haslayer(Raw):
        payload = bytes(pkt[Raw].load)
        try:
            text = payload[:20].decode('utf-8', errors='ignore')
            if text.startswith(('GET ', 'POST ', 'PUT ', 'DELETE ', 'HTTP/')):
                return 'HTTP'
        except Exception:
            pass
    
    return f'TCP/{dst_port}' if pkt.haslayer(TCP) else f'UDP/{dst_port}'


def analyze_setup_pcap(pcap_file: str) -> Dict:
    """
    Analyze setup phase PCAP file for sensitive information
    
    Args:
        pcap_file: Path to PCAP file
        
    Returns:
        Dictionary containing analysis results
    """
    device_id = os.path.basename(pcap_file)[:4]
    print(f"Analyzing setup traffic for device: {device_id}")
    
    packets = rdpcap(pcap_file)
    print(f"Loaded {len(packets)} packets")
    
    results = {
        'device_id': device_id,
        'total_packets': len(packets),
        'plaintext_packets': 0,
        'encrypted_packets': 0,
        'protocols': Counter(),
        'sensitive_info_found': defaultdict(list),
        'exposed_endpoints': set(),
        'plaintext_payloads': []
    }
    
    for pkt in packets:
        if not pkt.haslayer(IP):
            continue
        
        src_ip = pkt[IP].src
        dst_ip = pkt[IP].dst
        src_port = dst_port = 0
        
        if pkt.haslayer(TCP):
            src_port = pkt[TCP].sport
            dst_port = pkt[TCP].dport
        elif pkt.haslayer(UDP):
            src_port = pkt[UDP].sport
            dst_port = pkt[UDP].dport
        
        protocol = identify_protocol(pkt, src_port, dst_port)
        results['protocols'][protocol] += 1
        
        # Analyze payload if present
        if pkt.haslayer(Raw):
            payload = bytes(pkt[Raw].load)
            
            if is_plaintext(payload):
                results['plaintext_packets'] += 1
                
                try:
                    text_payload = payload.decode('utf-8', errors='ignore')
                except Exception:
                    text_payload = str(payload)
                
                # Extract sensitive information
                sensitive_info = extract_sensitive_info(text_payload)
                
                if sensitive_info:
                    results['exposed_endpoints'].add(f"{dst_ip}:{dst_port}")
                    
                    for category, values in sensitive_info.items():
                        for value in values:
                            if value not in results['sensitive_info_found'][category]:
                                results['sensitive_info_found'][category].append(value)
                    
                    results['plaintext_payloads'].append({
                        'timestamp': float(pkt.time),
                        'src_ip': src_ip,
                        'dst_ip': dst_ip,
                        'src_port': src_port,
                        'dst_port': dst_port,
                        'protocol': protocol,
                        'payload_size': len(payload),
                        'sensitive_info': sensitive_info,
                        'payload_preview': text_payload[:500]
                    })
            else:
                results['encrypted_packets'] += 1
    
    results['exposed_endpoints'] = list(results['exposed_endpoints'])
    results['sensitive_info_found'] = dict(results['sensitive_info_found'])
    results['protocols'] = dict(results['protocols'])
    
    return results


def generate_summary_report(all_results: List[Dict], output_dir: str):
    """Generate summary report for all devices"""
    summary_data = []
    
    for result in all_results:
        sensitive_types = list(result['sensitive_info_found'].keys())
        
        # Map to paper terminology
        sensitive_info_str = []
        if 'device_id' in sensitive_types:
            sensitive_info_str.append('Device_ID')
        if 'device_key' in sensitive_types:
            sensitive_info_str.append('Device_key')
        if 'user_token' in sensitive_types:
            sensitive_info_str.append('user_token')
        if 'account_credentials' in sensitive_types:
            sensitive_info_str.append('account credentials')
        if 'device_type' in sensitive_types:
            sensitive_info_str.append('Device_type')
        if 'firmware_version' in sensitive_types:
            sensitive_info_str.append('Device firmware version')
        if 'hardware_info' in sensitive_types:
            sensitive_info_str.append('Device hardware code')
        if 'sdk_info' in sensitive_types:
            sensitive_info_str.append('sdk version')
        
        summary_data.append({
            'Device_Index': result['device_id'],
            'Total_Packets': result['total_packets'],
            'Plaintext_Packets': result['plaintext_packets'],
            'Encrypted_Packets': result['encrypted_packets'],
            'Has_Sensitive_Info': len(sensitive_types) > 0,
            'Sensitive_Info_Types': ', '.join(sensitive_info_str),
            'Exposed_Endpoints': ', '.join(result['exposed_endpoints'][:5]),
            'Top_Protocols': ', '.join([f"{p}:{c}" for p, c in 
                                        sorted(result['protocols'].items(), 
                                               key=lambda x: x[1], reverse=True)[:3]])
        })
    
    df = pd.DataFrame(summary_data)
    df.to_csv(os.path.join(output_dir, 'setup_analysis_summary.csv'), index=False)
    
    # Generate text report
    with open(os.path.join(output_dir, 'setup_analysis_report.txt'), 'w') as f:
        f.write("=" * 70 + "\n")
        f.write("SETUP PHASE SENSITIVE INFORMATION ANALYSIS REPORT\n")
        f.write("=" * 70 + "\n\n")
        
        total_devices = len(all_results)
        exposed_devices = sum(1 for r in all_results if r['sensitive_info_found'])
        protected_devices = total_devices - exposed_devices
        
        f.write(f"Total devices analyzed: {total_devices}\n")
        f.write(f"Devices with exposed sensitive info: {exposed_devices} ({exposed_devices/total_devices*100:.1f}%)\n")
        f.write(f"Devices with protected data: {protected_devices} ({protected_devices/total_devices*100:.1f}%)\n\n")
        
        f.write("-" * 70 + "\n")
        f.write("DEVICES WITH SENSITIVE INFORMATION EXPOSURE\n")
        f.write("-" * 70 + "\n\n")
        
        for result in all_results:
            if result['sensitive_info_found']:
                f.write(f"Device: {result['device_id']}\n")
                f.write(f"  Sensitive Info Types: {list(result['sensitive_info_found'].keys())}\n")
                f.write(f"  Exposed Endpoints: {result['exposed_endpoints'][:3]}\n")
                f.write(f"  Plaintext Packets: {result['plaintext_packets']}\n")
                f.write("\n")
        
        f.write("-" * 70 + "\n")
        f.write("SENSITIVE INFORMATION CATEGORIES SUMMARY\n")
        f.write("-" * 70 + "\n\n")
        
        category_counts = Counter()
        for result in all_results:
            for category in result['sensitive_info_found'].keys():
                category_counts[category] += 1
        
        for category, count in category_counts.most_common():
            f.write(f"  {category}: {count} devices\n")
    
    print(f"\nSummary saved to {output_dir}/setup_analysis_summary.csv")
    print(f"Report saved to {output_dir}/setup_analysis_report.txt")


def batch_analyze(pcap_dir: str, output_dir: str):
    """Analyze all setup PCAP files in directory"""
    os.makedirs(output_dir, exist_ok=True)
    
    pcap_files = sorted([
        os.path.join(pcap_dir, f) 
        for f in os.listdir(pcap_dir) 
        if f.endswith('.pcap')
    ])
    
    print(f"Found {len(pcap_files)} setup PCAP files\n")
    
    all_results = []
    
    for pcap_file in pcap_files:
        try:
            result = analyze_setup_pcap(pcap_file)
            all_results.append(result)
            
            # Save individual device result
            device_id = result['device_id']
            
            # Save detailed JSON
            json_output = {
                'device_id': result['device_id'],
                'total_packets': result['total_packets'],
                'plaintext_packets': result['plaintext_packets'],
                'encrypted_packets': result['encrypted_packets'],
                'protocols': result['protocols'],
                'sensitive_info_found': result['sensitive_info_found'],
                'exposed_endpoints': result['exposed_endpoints']
            }
            
            with open(os.path.join(output_dir, f'{device_id}_setup_analysis.json'), 'w') as f:
                json.dump(json_output, f, indent=2)
            
            # Save plaintext payloads if any sensitive info found
            if result['plaintext_payloads']:
                df_payloads = pd.DataFrame(result['plaintext_payloads'])
                df_payloads.to_csv(
                    os.path.join(output_dir, f'{device_id}_plaintext_payloads.csv'),
                    index=False
                )
            
            print(f"  -> Sensitive info found: {list(result['sensitive_info_found'].keys()) or 'None'}\n")
            
        except Exception as e:
            print(f"Error processing {pcap_file}: {e}\n")
    
    # Generate summary report
    if all_results:
        generate_summary_report(all_results, output_dir)
    
    return all_results


def main():
    parser = argparse.ArgumentParser(
        description="Analyze IoT device setup traffic for sensitive information exposure"
    )
    parser.add_argument(
        "input",
        help="PCAP file or directory containing setup PCAP files"
    )
    parser.add_argument(
        "--output", "-o",
        default="setup_analysis_results",
        help="Output directory (default: setup_analysis_results)"
    )
    args = parser.parse_args()
    
    if os.path.isdir(args.input):
        batch_analyze(args.input, args.output)
    else:
        os.makedirs(args.output, exist_ok=True)
        result = analyze_setup_pcap(args.input)
        
        # Save result
        device_id = result['device_id']
        with open(os.path.join(args.output, f'{device_id}_setup_analysis.json'), 'w') as f:
            json.dump({
                'device_id': result['device_id'],
                'total_packets': result['total_packets'],
                'plaintext_packets': result['plaintext_packets'],
                'encrypted_packets': result['encrypted_packets'],
                'protocols': result['protocols'],
                'sensitive_info_found': result['sensitive_info_found'],
                'exposed_endpoints': result['exposed_endpoints']
            }, f, indent=2)
        
        print(f"\nResults saved to {args.output}/{device_id}_setup_analysis.json")
        
        if result['sensitive_info_found']:
            print(f"Sensitive information found: {list(result['sensitive_info_found'].keys())}")
        else:
            print("No sensitive information exposure detected.")


if __name__ == "__main__":
    main()
