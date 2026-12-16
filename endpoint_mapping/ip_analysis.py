#!/usr/bin/env python3
"""
Endpoint Mapping

Collects the public IPv4 and IPv6 destinations in each capture and looks up
their autonomous system, organization, and country.
"""

import argparse
import glob
import ipaddress
import os
import subprocess
import time
from functools import lru_cache

import pandas as pd
from ipwhois import IPWhois

UNKNOWN = {"asn": "Unknown", "as_name": "Unknown", "organization": "Unknown", "country": "Unknown"}


def destination_ips(pcap_file):
    """Return the public destination addresses in a capture"""
    output = subprocess.run(
        ["tshark", "-n", "-r", pcap_file, "-T", "fields", "-E", "occurrence=f",
         "-e", "ip.dst", "-e", "ipv6.dst"], capture_output=True, text=True).stdout
    return sorted(ip for ip in set(output.split()) if ipaddress.ip_address(ip).is_global
                  and not ipaddress.ip_address(ip).is_multicast)


@lru_cache(maxsize=None)
def lookup(ip, retries=3):
    """Query RDAP for an IP address"""
    for _ in range(retries):
        try:
            result = IPWhois(ip).lookup_rdap(depth=0)
            return {
                "asn": result.get("asn") or "Unknown",
                "as_name": result.get("asn_description") or "Unknown",
                "organization": (result.get("network") or {}).get("name") or "Unknown",
                "country": result.get("asn_country_code") or "Unknown",
            }
        except Exception:
            time.sleep(1)
    return UNKNOWN


def main():
    parser = argparse.ArgumentParser(description="Map the endpoints contacted in PCAP files")
    parser.add_argument("input", help="Directory containing PCAP files")
    parser.add_argument("--output", "-o", default="endpoint_results", help="Output directory")
    args = parser.parse_args()

    rows = []
    for pcap_file in sorted(glob.glob(os.path.join(args.input, "*.pcap"))):
        device = os.path.basename(pcap_file)[:4].upper()
        ips = destination_ips(pcap_file)
        print(f"{device}: {len(ips)} public destinations")
        for ip in ips:
            version = ipaddress.ip_address(ip).version
            rows.append({"device": device, "ip_version": version, "ip": ip, **lookup(ip)})
    if not rows:
        print("No public destinations found")
        return

    os.makedirs(args.output, exist_ok=True)
    df = pd.DataFrame(rows).drop_duplicates(["device", "ip"])
    df.to_csv(os.path.join(args.output, "endpoints.csv"), index=False)
    for column in ("country", "organization", "asn"):
        table = df.groupby(["ip_version", column])["ip"].nunique().sort_values(ascending=False)
        table.to_csv(os.path.join(args.output, f"endpoints_by_{column}.csv"))
    print(f"Results saved to {args.output}/")


if __name__ == "__main__":
    main()
