import sys
from pathlib import Path
from scapy.all import rdpcap
from rules import (
    detect_arp_spoofing,
    detect_cleartext_protocols,
    detect_port_scans,
    find_http_port_80,
)


def summarize_capture(capture_path: Path):
    packets = rdpcap(str(capture_path))
    port_80_packets = find_http_port_80(packets)
    arp_alerts = detect_arp_spoofing(packets)
    scan_alerts = detect_port_scans(packets)
    cleartext_alerts = detect_cleartext_protocols(packets)

    print(f"Loaded: {capture_path}")
    print(f"Total packets: {len(packets)}")
    print(f"TCP port 80 packets: {len(port_80_packets)}")

    if arp_alerts:
        print(f"ARP spoofing alerts ({len(arp_alerts)}):")
        for ip, macs in arp_alerts:
            print(f"  - IP {ip} seen with multiple MACs: {', '.join(macs)}")
    else:
        print("ARP spoofing alerts: 0")

    if scan_alerts:
        print(f"Port scan alerts ({len(scan_alerts)}):")
        for src_ip, dst_ip, count, sample_ports in scan_alerts:
            ports_preview = ", ".join(str(p) for p in sample_ports)
            print(f"  - {src_ip} -> {dst_ip}: {count} unique SYN ports (e.g., {ports_preview})")
    else:
        print("Port scan alerts: 0")

    if cleartext_alerts:
        print(f"Cleartext protocol alerts ({len(cleartext_alerts)}):")
        for src_ip, dst_ip, proto, marker in cleartext_alerts:
            extra = f" [marker: {marker}]" if marker else ""
            print(f"  - {src_ip} -> {dst_ip} ({proto}){extra}")
    else:
        print("Cleartext protocol alerts: 0")


def main():
    if len(sys.argv) < 2:
        print("Usage: python auditor.py <path_to_capture.pcapng>")
        sys.exit(1)

    capture_path = Path(sys.argv[1])
    if not capture_path.exists():
        print(f"Error: File not found -> {capture_path}")
        sys.exit(1)

    summarize_capture(capture_path)


if __name__ == "__main__":
    main()