@"
# netleak-auditor

A modular Python command-line network packet auditing tool built with **Scapy** to inspect `.pcapng` packet captures for common network security threats and exposure indicators.

## Features

- **HTTP Port 80 Traffic Detection (`find_http_port_80`)**: Flags TCP traffic on port `80`.
- **ARP Spoofing Detection (`detect_arp_spoofing`)**: Identifies IP addresses mapped to multiple MAC addresses within a capture.
- **TCP SYN Port Scan Detection (`detect_port_scans`)**: Detects reconnaissance activity where a single source IP sends SYN-only probes across a configurable threshold of unique destination ports on a target host.
- **Cleartext Protocol & Credential Exposure (`detect_cleartext_protocols`)**: Flags legacy plaintext protocols (`FTP` port `21`, `Telnet` port `23`, `HTTP` port `80`) and scans `Raw` payloads for sensitive markers (`USER `, `PASS `, `Authorization:`, `password=`, `passwd=`).

## Project Structure

netleak-auditor/
├── auditor.py          # CLI entry point for auditing .pcapng files
├── rules.py            # Modular Scapy packet inspection rules
├── requirements.txt    # Python dependencies
├── samples/            # Sample .pcapng capture files
└── .gitignore

## Setup

1. **Clone the repository**
   ```bash
   git clone [https://github.com/ouadyomar087-ux/netleak-auditor.git](https://github.com/ouadyomar087-ux/netleak-auditor.git)
   cd netleak-auditor
