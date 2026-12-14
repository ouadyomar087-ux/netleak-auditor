from pathlib import Path
from scapy.all import ARP, Ether, IP, Raw, TCP, wrpcap


def build_synthetic_capture(output_path: Path):
    output_path.parent.mkdir(parents=True, exist_ok=True)
    packets = []

    # 1. HTTP port 80 traffic
    packets.append(
        Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
        / IP(src="192.0.2.10", dst="198.51.100.20")
        / TCP(sport=51514, dport=80, flags="S")
    )

    # 2. ARP spoofing: same sender IP (192.0.2.1) with two different MACs
    packets.append(
        Ether(src="02:00:00:00:00:01", dst="ff:ff:ff:ff:ff:ff")
        / ARP(op=2, psrc="192.0.2.1", hwsrc="02:00:00:00:00:01", pdst="192.0.2.10", hwdst="02:00:00:00:00:02")
    )
    packets.append(
        Ether(src="02:00:00:00:00:99", dst="ff:ff:ff:ff:ff:ff")
        / ARP(op=2, psrc="192.0.2.1", hwsrc="02:00:00:00:00:99", pdst="192.0.2.10", hwdst="02:00:00:00:00:02")
    )

    # 3. TCP SYN port scan: 20 unique destination ports (flags="S")
    for port in range(100, 120):
        packets.append(
            Ether(src="02:00:00:00:00:05", dst="02:00:00:00:00:06")
            / IP(src="198.51.100.10", dst="203.0.113.50")
            / TCP(sport=44000 + port, dport=port, flags="S")
        )

    # 4. Cleartext FTP port 21 + sensitive marker ("USER ")
    packets.append(
        Ether(src="02:00:00:00:00:02", dst="02:00:00:00:00:03")
        / IP(src="192.0.2.15", dst="198.51.100.25")
        / TCP(sport=52222, dport=21, flags="PA")
        / Raw(load=b"USER demo_user\r\n")
    )

    wrpcap(str(output_path), packets)
    print(f"Wrote {len(packets)} synthetic packets to {output_path}")


if __name__ == "__main__":
    build_synthetic_capture(Path("samples/sample.pcapng"))