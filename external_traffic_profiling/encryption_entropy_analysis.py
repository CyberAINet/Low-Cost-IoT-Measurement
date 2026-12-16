#!/usr/bin/env python3
"""
IoT Traffic Flow Classification by Encryption Status

This script classifies packets into different categories based on
entropy thresholds, payload size, inter-arrival times, and port numbers.
Categories: Encrypted, Plaintext, Heartbeat, Video, Broadcast, Multicast, Uncertain
"""

import os
import sys
import re
from collections import defaultdict

import numpy as np
import pandas as pd
from scapy.all import rdpcap, Ether, ARP, IP, IPv6, TCP, UDP, Raw


# Configuration parameters
# Bits per byte; dividing by 8 gives the normalized thresholds 0.86 and 0.55
HIGH_ENTROPY_THRESHOLD = 6.9
LOW_ENTROPY_THRESHOLD = 4.4
PAYLOAD_MAX_HEARTBEAT = 64  # Heartbeat payload <= 64 bytes
MIN_IAT_HEARTBEAT = 0.5     # Minimum inter-arrival time for heartbeat
HEARTBEAT_PORTS = {1883, 5683} | set(range(10000, 40000))

VIDEO_MIN_SIZE = 600
VIDEO_RATE_PKTS = 300       # 3 seconds >= 300 packets indicates video
VIDEO_PORTS = {554, 8554, 1935}

MAGIC_HEARTBEAT = {b'\x2c\x8a', b'1TEG'}

KEEP_MULTICAST_SEPARATE = False  # If False, merge into Broadcast


def extract_device_name(filename):
    """Extract device name from filename"""
    match = re.match(r'([A-Z]{2}\d{2})', os.path.basename(filename).upper())
    return match.group(1) if match else "Unknown"


def calculate_entropy(buf: bytes) -> float:
    """Calculate Shannon entropy of byte data"""
    if not buf:
        return 0.0
    freq = np.bincount(np.frombuffer(buf, dtype=np.uint8), minlength=256)
    p = freq[freq > 0] / len(buf)
    return -(p * np.log2(p)).sum()


def classify_by_entropy(entropy):
    """Classify traffic based on entropy value"""
    if entropy >= HIGH_ENTROPY_THRESHOLD:
        return "Encrypted"
    elif entropy <= LOW_ENTROPY_THRESHOLD:
        return "Plaintext"
    else:
        return "Uncertain"


def is_ipv4_directed_broadcast(ip_pkt):
    """Check if packet is IPv4 directed broadcast"""
    return ip_pkt.dst.endswith('.255')


def is_ipv4_multicast(ip_pkt):
    """Check if packet is IPv4 multicast"""
    first_oct = int(ip_pkt.dst.split('.')[0])
    return 224 <= first_oct <= 239


def is_ipv6_multicast(ipv6_pkt):
    """Check if packet is IPv6 multicast"""
    return ipv6_pkt.dst.lower().startswith('ff')


def quick_label(pkt, state):
    """Quick classification for heartbeat and video traffic"""
    if Raw not in pkt:
        return None
    
    payload = bytes(pkt[Raw])
    size = len(pkt[Raw])
    timestamp = pkt.time

    # Heartbeat detection
    if size <= PAYLOAD_MAX_HEARTBEAT:
        last = state.get('last_ts')
        cyclic = last and timestamp - last >= MIN_IAT_HEARTBEAT * 0.8
        l4 = pkt[UDP] if UDP in pkt else pkt[TCP]
        port_match = l4.sport in HEARTBEAT_PORTS or l4.dport in HEARTBEAT_PORTS
        if cyclic or port_match or payload[:4] in MAGIC_HEARTBEAT:
            return "Heartbeat"

    # Video detection
    if size >= VIDEO_MIN_SIZE:
        l4 = pkt[UDP] if UDP in pkt else pkt[TCP]
        if l4.sport in VIDEO_PORTS or l4.dport in VIDEO_PORTS:
            return "Video"
    
    return None


def analyze_pcap(path):
    """Analyze a single PCAP file"""
    try:
        pkts = rdpcap(path)
    except Exception as e:
        print(f"[!] Read error {path}: {e}")
        return None

    counts = {
        'enc': 0, 'plain': 0,
        'enc_hb': 0, 'plain_hb': 0,  # Encrypted and plaintext heartbeat
        'vid': 0, 'bcast': 0, 'mcast': 0, 'unc': 0
    }
    total = 0

    flows = defaultdict(lambda: {"last_ts": None, "pkts3s": [], "video": False})

    for pkt in pkts:
        total += 1

        # Broadcast / Multicast detection
        if ARP in pkt or (Ether in pkt and pkt[Ether].dst.startswith('ff:ff:ff:ff:ff:ff')):
            counts['bcast'] += 1
            continue

        if IP in pkt:
            if is_ipv4_directed_broadcast(pkt[IP]):
                counts['bcast'] += 1
                continue
            if is_ipv4_multicast(pkt[IP]):
                counts['mcast'] += 1
                continue
        
        if IPv6 in pkt and is_ipv6_multicast(pkt[IPv6]):
            counts['mcast'] += 1
            continue
        
        if IP in pkt and pkt[IP].proto == 2:  # IGMP control
            counts['mcast'] += 1
            continue

        if IP not in pkt or (TCP not in pkt and UDP not in pkt):
            counts['unc'] += 1
            continue

        l4 = pkt[TCP] if TCP in pkt else pkt[UDP]
        key = f"{pkt[IP].src}:{l4.sport}-{pkt[IP].dst}:{l4.dport}"
        state = flows[key]

        # Quick label
        label = quick_label(pkt, state)
        state['last_ts'] = pkt.time

        # Sliding window video confirmation
        if not label and UDP in pkt and Raw in pkt and len(pkt[Raw]) >= VIDEO_MIN_SIZE:
            state['pkts3s'].append(pkt.time)
            state['pkts3s'] = [t for t in state['pkts3s'] if pkt.time - t <= 3]
            if len(state['pkts3s']) >= VIDEO_RATE_PKTS:
                state['video'] = True
        
        if state['video']:
            label = "Video"

        if label == "Heartbeat":
            if Raw in pkt:
                ent = calculate_entropy(bytes(pkt[Raw]))
                if ent >= HIGH_ENTROPY_THRESHOLD:
                    counts['enc_hb'] += 1
                elif ent <= LOW_ENTROPY_THRESHOLD:
                    counts['plain_hb'] += 1
                else:
                    counts['unc'] += 1
            else:
                counts['unc'] += 1
            continue

        if label == "Video":
            counts['vid'] += 1
            continue

        if Raw in pkt:
            classification = classify_by_entropy(calculate_entropy(bytes(pkt[Raw])))
            if classification == "Encrypted":
                counts['enc'] += 1
            elif classification == "Plaintext":
                counts['plain'] += 1
            else:
                counts['unc'] += 1
        else:
            counts['unc'] += 1

    if not KEEP_MULTICAST_SEPARATE:
        counts['bcast'] += counts['mcast']
        counts['mcast'] = 0

    total = max(total, 1)
    ratios = {k: v / total for k, v in counts.items()}
    return {"device": extract_device_name(path), "total": total, **ratios}


def main():
    root = sys.argv[1] if len(sys.argv) > 1 else "."
    pcaps = sorted(os.path.join(r, f)
                   for r, _, fs in os.walk(root)
                   for f in fs if f.endswith(".pcap"))
    
    if not pcaps:
        print("No PCAP files found")
        return

    rows = []
    for p in pcaps:
        print("•", os.path.basename(p))
        result = analyze_pcap(p)
        if result:
            rows.append(result)

    df = pd.DataFrame({
        "Device": [r["device"] for r in rows],
        "Encrypted %": [r["enc"] * 100 for r in rows],
        "Plaintext %": [r["plain"] * 100 for r in rows],
        "Encrypted HB %": [r["enc_hb"] * 100 for r in rows],
        "Plaintext HB %": [r["plain_hb"] * 100 for r in rows],
        "Video %": [r["vid"] * 100 for r in rows],
        "Broadcast %": [r["bcast"] * 100 for r in rows],
        "Multicast %": [r["mcast"] * 100 for r in rows],
        "Uncertain %": [r["unc"] * 100 for r in rows],
        "Total Packets": [r["total"] for r in rows]
    })
    
    df.to_csv("encryption_summary.csv", index=False)
    print("Saved to encryption_summary.csv (packet-based)")


if __name__ == "__main__":
    main()
