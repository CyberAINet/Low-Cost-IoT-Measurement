#!/usr/bin/env python3
"""
HAR File Extractor for Companion App Traffic

Extracts key-value pairs, URLs, and domains from HTTP Archive (HAR) files
exported by HTTP Toolkit, for the sensitive data flow analysis.
"""

import argparse
import glob
import json
import os
from urllib.parse import urlparse

import pandas as pd


def extract_key_values(data, parent_key=""):
    """Recursively yield all key-value pairs and keep their hierarchy"""
    if isinstance(data, dict):
        for key, value in data.items():
            yield from extract_key_values(value, f"{parent_key}.{key}" if parent_key else key)
    elif isinstance(data, list):
        for i, item in enumerate(data):
            yield from extract_key_values(item, f"{parent_key}[{i}]")
    else:
        yield parent_key, data


def extract_har(har_file):
    """Extract payload labels, values, URLs, and domains from a HAR file"""
    app_name = os.path.splitext(os.path.basename(har_file))[0]
    with open(har_file, "r", encoding="utf-8") as f:
        entries = json.load(f).get("log", {}).get("entries", [])

    rows = []
    for entry in entries:
        request, response = entry.get("request", {}), entry.get("response", {})
        url = request.get("url", "")
        bodies = (
            ("request", (request.get("postData") or {}).get("text")),
            ("response", (response.get("content") or {}).get("text")),
        )
        for direction, body in bodies:
            try:
                parsed = json.loads(body)
            except (TypeError, ValueError):
                continue
            for key, value in extract_key_values(parsed):
                rows.append({
                    "App": app_name, "Direction": direction, "Payload_Label": key,
                    "Value": value, "URL": url, "Domain": urlparse(url).hostname,
                })
    return rows


def main():
    parser = argparse.ArgumentParser(description="Extract key-value pairs from HAR files")
    parser.add_argument("input", help="Directory containing HAR files")
    parser.add_argument("--output", "-o", default="har_extracted.csv", help="Output CSV file")
    args = parser.parse_args()

    rows = []
    for har_file in sorted(glob.glob(os.path.join(args.input, "*.har"))):
        print(f"Processing: {har_file}")
        rows.extend(extract_har(har_file))
    pd.DataFrame(rows).to_csv(args.output, index=False, encoding="utf-8-sig")
    print(f"Saved {len(rows)} key-value pairs to {args.output}")


if __name__ == "__main__":
    main()
