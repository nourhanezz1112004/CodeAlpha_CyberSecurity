#!/usr/bin/env python3
"""
Network Packet Analyzer
=======================
Captures and analyzes network packets, displaying detailed information
about each packet's structure, protocols, and payload.

Requirements:
    pip install scapy colorama
    Windows : install Npcap from https://npcap.com
    Linux/Mac: run with sudo

Usage:
    sudo python3 packet_analyzer.py
    sudo python3 packet_analyzer.py --count 50
    sudo python3 packet_analyzer.py --filter "tcp port 80"
    sudo python3 packet_analyzer.py --save capture.pcap
    sudo python3 packet_analyzer.py --list-ifaces
"""

import argparse
import signal
import sys
import time
from collections import Counter, defaultdict
from datetime import datetime


try:
    from scapy.all import (
        sniff, wrpcap,
        Ether, IP, IPv6,
        TCP, UDP, ICMP, ICMPv6EchoRequest,
        DNS, DNSQR, DNSRR,
        ARP, Raw,
        get_if_list
    )
except ImportError:
    print("ERROR: scapy is not installed. Run:  pip install scapy")
    sys.exit(1)

try:
    from colorama import init, Fore, Style
    init(autoreset=True)
    C = {
        "reset":  Style.RESET_ALL,
        "bold":   Style.BRIGHT,
        "tcp":    Fore.CYAN,
        "udp":    Fore.GREEN,
        "icmp":   Fore.YELLOW,
        "dns":    Fore.MAGENTA,
        "http":   Fore.BLUE,
        "arp":    Fore.WHITE,
        "other":  Fore.WHITE,
        "header": Fore.WHITE + Style.BRIGHT,
        "dim":    Style.DIM,
        "src":    Fore.GREEN,
        "dst":    Fore.RED,
        "info":   Fore.CYAN,
        "warn":   Fore.YELLOW,
        "ok":     Fore.GREEN + Style.BRIGHT,
    }
except ImportError:
    # No colors if colorama is not installed
    C = defaultdict(str)



WELL_KNOWN_PORTS = {
    20: "FTP-data", 21: "FTP",  22: "SSH",        23: "Telnet",
    25: "SMTP",     53: "DNS",  67: "DHCP",        68: "DHCP",
    80: "HTTP",    110: "POP3", 143: "IMAP",       443: "HTTPS",
  3306: "MySQL", 5432: "PostgreSQL", 6379: "Redis",
  8080: "HTTP-alt", 8443: "HTTPS-alt",
}

TCP_FLAGS = {
    0x001: "FIN", 0x002: "SYN", 0x004: "RST",
    0x008: "PSH", 0x010: "ACK", 0x020: "URG",
}



class Stats:
    def __init__(self):
        self.total       = 0
        self.total_bytes = 0
        self.protocols   = Counter()
        self.src_ips     = Counter()
        self.dst_ips     = Counter()
        self.ports       = Counter()
        self.start_time  = time.time()
        self.captured    = []          # kept in memory for optional pcap save

    def update(self, pkt, proto_name):
        self.total       += 1
        self.total_bytes += len(pkt)
        self.protocols[proto_name] += 1
        self.captured.append(pkt)

        if IP in pkt:
            self.src_ips[pkt[IP].src] += 1
            self.dst_ips[pkt[IP].dst] += 1

    def elapsed(self):
        return time.time() - self.start_time

    def rate(self):
        t = self.elapsed()
        return self.total / t if t > 0 else 0


stats = Stats()



def port_name(port: int) -> str:
    """Return the well-known service name for a port number, or the number itself."""
    return WELL_KNOWN_PORTS.get(port, str(port))


def tcp_flags_str(flags: int) -> str:
    """Convert a TCP flags bitmask to a human-readable string like SYN|ACK."""
    active = [name for bit, name in TCP_FLAGS.items() if flags & bit]
    return "|".join(active) if active else hex(flags)


def hex_dump(data: bytes, max_bytes: int = 128) -> str:
    """
    Format raw bytes as a classic hex dump:
      0000  47 45 54 20 2f 20 48 54  54 50 2f 31 2e 31 0d 0a  GET / HTTP/1.1..
    """
    lines = []
    data = data[:max_bytes]
    for i in range(0, len(data), 16):
        chunk    = data[i:i+16]
        hex_part = " ".join(f"{b:02x}" for b in chunk)
        asc_part = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"  {i:04x}  {hex_part:<48}  {asc_part}")
    if len(data) == max_bytes:
        lines.append(f"  {C['dim']}... (showing first {max_bytes} bytes only){C['reset']}")
    return "\n".join(lines)


def separator(char="─", width=72, color="dim"):
    return C[color] + char * width + C["reset"]



def analyze_ethernet(pkt) -> str:
    """Extract and format Ethernet (Layer 2) fields."""
    if Ether not in pkt:
        return ""
    eth = pkt[Ether]
    return (f"  {C['dim']}[Ethernet]{C['reset']}"
            f"  src_mac={eth.src}"
            f"  dst_mac={eth.dst}"
            f"  type=0x{eth.type:04x}")


def analyze_ip(pkt) -> tuple[str, str]:
    """
    Extract and format IP (Layer 3) fields.
    Returns (formatted_line, protocol_name).
    """
    if IP in pkt:
        ip = pkt[IP]
        line = (f"  {C['dim']}[IPv4]{C['reset']}"
                f"  {C['src']}{ip.src}{C['reset']}"
                f"  ->  {C['dst']}{ip.dst}{C['reset']}"
                f"  TTL={ip.ttl}"
                f"  len={ip.len}")
        return line, str(ip.proto)
    elif IPv6 in pkt:
        ip6 = pkt[IPv6]
        line = (f"  {C['dim']}[IPv6]{C['reset']}"
                f"  {C['src']}{ip6.src}{C['reset']}"
                f"  ->  {C['dst']}{ip6.dst}{C['reset']}")
        return line, "IPv6"
    return "", "Unknown"


def analyze_transport(pkt) -> tuple[str, str]:
    """
    Extract and format Transport layer (Layer 4) fields.
    Handles TCP, UDP, ICMP, and ARP.
    Returns (formatted_line, protocol_name).
    """
    if TCP in pkt:
        tcp   = pkt[TCP]
        flags = tcp_flags_str(int(tcp.flags))
        sport = port_name(tcp.sport)
        dport = port_name(tcp.dport)
        line  = (f"  {C['tcp']}[TCP]{C['reset']}"
                 f"  {sport} -> {dport}"
                 f"  flags=[{C['bold']}{flags}{C['reset']}]"
                 f"  seq={tcp.seq}"
                 f"  win={tcp.window}")
        return line, "TCP"

    elif UDP in pkt:
        udp   = pkt[UDP]
        sport = port_name(udp.sport)
        dport = port_name(udp.dport)
        line  = (f"  {C['udp']}[UDP]{C['reset']}"
                 f"  {sport} -> {dport}"
                 f"  len={udp.len}")
        return line, "UDP"

    elif ICMP in pkt:
        icmp  = pkt[ICMP]
        types = {0: "Echo Reply", 3: "Dest Unreachable",
                 8: "Echo Request", 11: "Time Exceeded"}
        t     = types.get(icmp.type, f"type={icmp.type}")
        line  = f"  {C['icmp']}[ICMP]{C['reset']}  {t}  code={icmp.code}"
        return line, "ICMP"

    elif ARP in pkt:
        arp  = pkt[ARP]
        op   = "Request" if arp.op == 1 else "Reply"
        line = (f"  {C['arp']}[ARP]{C['reset']}"
                f"  {op}"
                f"  {arp.psrc} -> {arp.pdst}"
                f"  hwsrc={arp.hwsrc}")
        return line, "ARP"

    return "", "Other"


def analyze_application(pkt) -> str:
    """
    Decode Application layer (Layer 7) content.
    Detects DNS queries/responses and HTTP requests/responses.
    """
    lines = []

    # DNS
    if DNS in pkt:
        dns = pkt[DNS]
        if dns.qr == 0 and dns.qd:       # Query
            name = dns.qd.qname.decode(errors="replace").rstrip(".")
            lines.append(f"  {C['dns']}[DNS Query]{C['reset']}  {name}")
        elif dns.qr == 1:                 # Response
            answers = []
            an = dns.an
            while an and an != 0:
                try:
                    answers.append(an.rdata if hasattr(an, "rdata") else "?")
                    an = an.payload if hasattr(an, "payload") else None
                except Exception:
                    break
            lines.append(f"  {C['dns']}[DNS Reply]{C['reset']}  {answers}")

    # HTTP
    if Raw in pkt:
        raw = pkt[Raw].load
        try:
            text       = raw.decode("utf-8", errors="replace")
            first_line = text.split("\r\n")[0][:120]

            if text.startswith(("GET ", "POST ", "PUT ", "DELETE ", "HEAD ")):
                lines.append(f"  {C['http']}[HTTP Request]{C['reset']}  {first_line}")
            elif text.startswith("HTTP/"):
                lines.append(f"  {C['http']}[HTTP Response]{C['reset']}  {first_line}")
            elif len(raw) > 0:
                lines.append(f"  {C['dim']}[Payload]{C['reset']}"
                              f"  {len(raw)} bytes  "
                              f"hex={raw[:12].hex()}...")
        except Exception:
            pass

    return "\n".join(lines)



packet_count = 0

def process_packet(pkt):
    """
    Called automatically by scapy for every captured packet.
    Analyzes all layers and prints a formatted summary + hex dump.
    """
    global packet_count
    packet_count += 1
    now = datetime.now().strftime("%H:%M:%S.%f")[:-3]

    # Analyze each layer
    eth_line          = analyze_ethernet(pkt)
    ip_line, ip_proto = analyze_ip(pkt)
    tr_line, proto    = analyze_transport(pkt)
    app_line          = analyze_application(pkt)

    # Fall back to IP proto number if transport layer is unrecognized
    if proto == "Other":
        proto = ip_proto

    # Pick color based on protocol
    color = C.get(proto.lower(), C["other"])

    # Print packet header
    print(separator())
    print(f"{color}#{packet_count:04d}{C['reset']}"
          f"  {C['dim']}{now}{C['reset']}"
          f"  {color}{C['bold']}{proto}{C['reset']}"
          f"  {len(pkt)} bytes")

    if eth_line: print(eth_line)
    if ip_line:  print(ip_line)
    if tr_line:  print(tr_line)
    if app_line: print(app_line)

    # Hex dump of raw payload
    if Raw in pkt:
        raw = bytes(pkt[Raw].load)
        if raw:
            print(f"  {C['dim']}-- Hex Dump ({min(len(raw), 128)} / {len(raw)} bytes) --{C['reset']}")
            print(hex_dump(raw))

    # Update statistics
    stats.update(pkt, proto)



def print_summary():
    """Print a final statistics summary after capture ends."""
    print("\n" + separator("=", color="header"))
    print(f"{C['header']}{'Capture Summary':^72}{C['reset']}")
    print(separator("=", color="header"))

    elapsed = stats.elapsed()
    print(f"\n  {'Total packets':<30} {stats.total}")
    print(f"  {'Total data':<30} {stats.total_bytes:,} bytes"
          f"  ({stats.total_bytes / 1024:.1f} KB)")
    print(f"  {'Capture duration':<30} {elapsed:.1f} seconds")
    print(f"  {'Average rate':<30} {stats.rate():.1f} packets/sec")

    if stats.protocols:
        print(f"\n  {C['bold']}Protocols:{C['reset']}")
        max_count = max(stats.protocols.values())
        for proto, count in stats.protocols.most_common():
            bar = "█" * int(count / max_count * 20)
            print(f"    {proto:<10} {bar:<20} {count}")

    if stats.src_ips:
        print(f"\n  {C['bold']}Top 5 sources:{C['reset']}")
        for ip, count in stats.src_ips.most_common(5):
            print(f"    {ip:<20} {count} packets")

    if stats.dst_ips:
        print(f"\n  {C['bold']}Top 5 destinations:{C['reset']}")
        for ip, count in stats.dst_ips.most_common(5):
            print(f"    {ip:<20} {count} packets")

    print(separator("=", color="header"))



def handle_exit(sig, frame):
    print(f"\n{C['warn']}Stopping capture...{C['reset']}")
    print_summary()

    if args.save and stats.captured:
        wrpcap(args.save, stats.captured)
        print(f"{C['ok']}Saved to: {args.save}{C['reset']}\n")

    sys.exit(0)



if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Network Packet Analyzer — Python + Scapy"
    )
    parser.add_argument("--count",  type=int, default=0,
                        help="Number of packets to capture (0 = unlimited)")
    parser.add_argument("--filter", type=str, default="",
                        help='BPF filter, e.g. "tcp port 80"')
    parser.add_argument("--iface",  type=str, default=None,
                        help="Network interface name (leave empty for default)")
    parser.add_argument("--save",   type=str, default=None,
                        help="Save captured packets to a .pcap file")
    parser.add_argument("--list-ifaces", action="store_true",
                        help="List available network interfaces and exit")
    args = parser.parse_args()

   
    if args.list_ifaces:
        print(f"{C['header']}Available interfaces:{C['reset']}")
        for iface in get_if_list():
            print(f"  * {iface}")
        sys.exit(0)

    
    signal.signal(signal.SIGINT, handle_exit)

    
    print(separator("=", color="header"))
    print(f"{C['header']}{'Network Packet Analyzer':^72}{C['reset']}")
    print(separator("=", color="header"))
    print(f"  Filter : {args.filter or '(all traffic)'}")
    print(f"  Count  : {args.count or 'unlimited'}")
    print(f"  Save   : {args.save or 'no'}")
    print(f"  Iface  : {args.iface or 'default'}")
    print(f"\n  {C['warn']}Press Ctrl+C to stop and show summary{C['reset']}\n")

    # Start sniffing
    sniff(
        iface=args.iface,
        filter=args.filter,
        count=args.count or 0,
        prn=process_packet,
        store=False,
    )

    print_summary()
    if args.save and stats.captured:
        wrpcap(args.save, stats.captured)
        print(f"{C['ok']}Saved to: {args.save}{C['reset']}\n")
