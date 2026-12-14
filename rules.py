from scapy.all import ARP, TCP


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