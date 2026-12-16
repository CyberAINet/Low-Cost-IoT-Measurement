#!/usr/bin/env python3
"""
TLS Connection Analysis

Lists every TLS connection over TCP in a capture (or a folder of captures) and
reports the negotiated version, the cipher suite, and the server name.

The negotiated version comes from the supported_versions extension of the
ServerHello, because the legacy version field reads 0x0303 for both TLS 1.2
and TLS 1.3 (RFC 8446).
"""

import argparse
import glob
import os
import subprocess
from collections import Counter

import pandas as pd

LEGACY_VERSIONS = {
    "0x0300": "SSL 3.0", "0x0301": "TLS 1.0",
    "0x0302": "TLS 1.1", "0x0303": "TLS 1.2",
}
TLS13 = "0x0304"
FIELDS = [
    "tcp.stream", "ip.version", "tls.handshake.type", "tls.handshake.version",
    "tls.handshake.extensions.supported_version",
    "tls.handshake.extensions_server_name", "tls.handshake.ciphersuite",
    "tcp.srcport", "tcp.dstport",
]


def read_hellos(pcap_file):
    """Return the fields of every ClientHello and ServerHello"""
    command = ["tshark", "-n", "-r", pcap_file,
               "-Y", "tcp && (tls.handshake.type == 1 || tls.handshake.type == 2)",
               "-T", "fields", "-E", "separator=|", "-E", "occurrence=a"]
    for field in FIELDS:
        command += ["-e", field]
    output = subprocess.run(command, capture_output=True, text=True).stdout
    return [dict(zip(FIELDS, line.split("|"))) for line in output.splitlines()]


def analyze_capture(pcap_file):
    """Merge the hello messages of each TCP stream into one connection record"""
    capture = os.path.splitext(os.path.basename(pcap_file))[0]
    connections = {}
    for hello in read_hellos(pcap_file):
        stream = hello["tcp.stream"]
        conn = connections.setdefault(stream, {
            "capture": capture, "stream": int(stream),
            "ip_version": hello["ip.version"].split(",")[0],
            "server_port": None, "sni": "", "offers_tls13": False,
            "negotiated_version": "No ServerHello", "cipher_suite": "",
        })
        types = hello["tls.handshake.type"].split(",")
        versions = hello["tls.handshake.extensions.supported_version"]
        if "1" in types:
            conn["server_port"] = hello["tcp.dstport"]
            conn["sni"] = hello["tls.handshake.extensions_server_name"] or conn["sni"]
            conn["offers_tls13"] |= TLS13 in versions
        if "2" in types:
            conn["server_port"] = conn["server_port"] or hello["tcp.srcport"]
            legacy = hello["tls.handshake.version"].split(",")[0]
            conn["negotiated_version"] = (
                "TLS 1.3" if TLS13 in versions else LEGACY_VERSIONS.get(legacy, legacy))
            conn["cipher_suite"] = hello["tls.handshake.ciphersuite"].split(",")[0]
    return list(connections.values())


def main():
    parser = argparse.ArgumentParser(description="Analyze TLS connections in PCAP files")
    parser.add_argument("input", help="PCAP file or directory")
    parser.add_argument("--output", "-o", default="tls_connections.csv", help="Output CSV file")
    args = parser.parse_args()

    files = (sorted(glob.glob(os.path.join(args.input, "*.pcap")))
             if os.path.isdir(args.input) else [args.input])
    rows = [row for path in files for row in analyze_capture(path)]
    if not rows:
        print("No TLS handshakes found")
        return

    df = pd.DataFrame(rows)
    df.to_csv(args.output, index=False)
    print(f"{len(df)} TLS connections in {len(files)} captures, saved to {args.output}")
    for ip_version, group in df.groupby("ip_version"):
        print(f"\nIPv{ip_version}: {len(group)} connections")
        for version, count in Counter(group["negotiated_version"]).most_common():
            print(f"  {version}: {count} ({100 * count / len(group):.1f}%)")


if __name__ == "__main__":
    main()
