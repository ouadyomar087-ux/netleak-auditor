from scapy.all import ARP, IP, Raw, TCP

CLEARTEXT_PORTS = {
    21: "FTP",
    23: "Telnet",
    80: "HTTP",
}

SENSITIVE_MARKERS = (
    b"USER ",
    b"PASS ",
    b"Authorization:",
    b"password=",
    b"passwd=",
)


def find_http_port_80(packets):
    matches = []
    for pkt in packets:
        if pkt.haslayer(TCP):
            sport = pkt[TCP].sport
            dport = pkt[TCP].dport
            if sport == 80 or dport == 80:
                matches.append(pkt)
    return matches


def detect_arp_spoofing(packets):
    ip_to_macs = {}

    for pkt in packets:
        if pkt.haslayer(ARP):
            src_ip = pkt[ARP].psrc
            src_mac = pkt[ARP].hwsrc

            if src_ip not in ip_to_macs:
                ip_to_macs[src_ip] = set()
            ip_to_macs[src_ip].add(src_mac)

    alerts = []
    for ip, macs in ip_to_macs.items():
        if len(macs) > 1:
            alerts.append((ip, sorted(macs)))

    return alerts


def detect_port_scans(packets, port_threshold=15):
    syn_targets = {}

    for pkt in packets:
        if pkt.haslayer(IP) and pkt.haslayer(TCP):
            if pkt[TCP].flags == "S":
                pair = (pkt[IP].src, pkt[IP].dst)
                if pair not in syn_targets:
                    syn_targets[pair] = set()
                syn_targets[pair].add(pkt[TCP].dport)

    alerts = []
    for (src_ip, dst_ip), ports in syn_targets.items():
        if len(ports) >= port_threshold:
            alerts.append((src_ip, dst_ip, len(ports), sorted(ports)[:10]))

    return alerts


def detect_cleartext_protocols(packets):
    # Track unique (src_ip, dst_ip, protocol, marker_found) findings
    seen = set()
    alerts = []

    for pkt in packets:
        if pkt.haslayer(IP) and pkt.haslayer(TCP):
            src_ip = pkt[IP].src
            dst_ip = pkt[IP].dst
            sport = pkt[TCP].sport
            dport = pkt[TCP].dport

            proto = CLEARTEXT_PORTS.get(dport) or CLEARTEXT_PORTS.get(sport)
            payload_bytes = bytes(pkt[Raw].load) if pkt.haslayer(Raw) else b""

            matched_marker = None
            for marker in SENSITIVE_MARKERS:
                if marker in payload_bytes:
                    matched_marker = marker.decode("ascii", errors="ignore").strip()
                    break

            if proto or matched_marker:
                label_proto = proto or "Cleartext-Payload"
                key = (src_ip, dst_ip, label_proto, matched_marker)
                if key not in seen:
                    seen.add(key)
                    alerts.append((src_ip, dst_ip, label_proto, matched_marker))

    return alerts