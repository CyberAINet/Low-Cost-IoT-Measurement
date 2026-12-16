# Low-Cost IoT Measurement

Code and data for the paper **"Traffic Measurement of Low-Cost Smart Home IoT Systems from Emerging Cross-Border Marketplaces."**

We study low-cost smart home devices sold on Temu, AliExpress, SHEIN, and TikTok Shop, together with their companion apps. The study combines two views of each system: the traffic of the device and the traffic of the app.

<p align="center">
  <img src="figures/overview.png" alt="Overview of the device-side and app-side measurement framework" width="100%">
</p>

## Repository Structure

| Part | Folder | Purpose |
|------|--------|---------|
| Setup behavior | `setup_behavior_analysis/` | Find sensitive information sent in plaintext during setup |
| Endpoint mapping | `endpoint_mapping/` | Map destination IPs to networks, organizations, and countries |
| External traffic | `external_traffic_profiling/`, `entropy_calculation/` | Identify protocols, then classify traffic by entropy and behavior |
| Local communication | `local_communication_analysis/` | Analyze DHCP and broadcast traffic |
| App traffic | `app_traffic_measurement/` | Extract data fields from app traffic and match them with the keyword library |
| TLS | `tls_analysis/` | Report TLS versions and cipher suites for devices and apps |

## Data

```
data/
└── device_traffic/
    ├── setup_behavior/        # traffic during device setup
    ├── external_traffic/      # traffic between devices and the Internet
    └── local_communication/   # traffic inside the home network
```

File names start with a device index. The prefix gives the marketplace: `AL` (AliExpress), `SH` (SHEIN), `TM` (Temu), and `TT` (TikTok Shop). Not every device has a capture in every folder. The app captures contain personal account data, so they are not included.

The captures are anonymized before release. This step removes or replaces part of the original content, so results computed on the released files can differ from those in the paper.

## Getting Started

The scripts need Python 3.10 or later and [Wireshark](https://www.wireshark.org/) with `tshark` on the path.

```bash
pip install -r requirements.txt

python tls_analysis/tls_analyzer.py data/device_traffic/external_traffic
python setup_behavior_analysis/setup_sensitive_analyzer.py data/device_traffic/setup_behavior
python external_traffic_profiling/traffic_classification.py data/device_traffic/external_traffic
python local_communication_analysis/dhcp_analysis.py data/device_traffic/local_communication/*.pcap
```

Most scripts describe their options with `--help`.

## Contact

Please open an issue for questions about the code or the data.
