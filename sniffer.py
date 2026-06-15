#!/usr/bin/env python3
r"""
Basic Network Sniffer - CodeAlpha Task 1
Captures and analyzes network traffic packets in real-time.
Usage: C:\Python312\python.exe sniffer.py [options]
Requires administrator privileges on Windows.
"""

import sys
import argparse
from datetime import datetime
from typing import Optional
import traceback

from scapy.all import sniff, get_if_list, get_if_hwaddr, Packet
from scapy.layers.inet import IP, TCP, UDP, ICMP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import Ether, ARP
from scapy.layers.dns import DNS
from colorama import init, Fore, Style  # type: ignore[import]
init(autoreset=True)  # Initialize colorama for cross-platform color support


class Colors:
    """ANSI color codes for terminal output."""
    RESET = "\033[0m"
    BOLD = "\033[1m"
    RED = "\033[91m"
    GREEN = "\033[92m"
    YELLOW = "\033[93m"
    BLUE = "\033[94m"
    CYAN = "\033[96m"
    GRAY = "\033[90m"


PROTOCOL_COLORS = {
    "TCP": Colors.GREEN,
    "UDP": Colors.BLUE,
    "ICMP": Colors.YELLOW,
    "ARP": Colors.CYAN,
    "DNS": Colors.CYAN,
    "IPv6": Colors.GRAY,
    "OTHER": Colors.RESET,
}

packet_count = 0


def format_payload(data: bytes, max_length: int = 50) -> str:
    """Convert raw bytes to printable string with truncation."""
    try:
        text = data.decode("utf-8", errors="replace")
        text = "".join(c if c.isprintable() else "." for c in text)
        if len(text) > max_length:
            text = text[:max_length] + "..."
        return text
    except (UnicodeDecodeError, AttributeError):
        hex_str = data.hex()[:max_length]
        return f"[hex] {hex_str}"


def extract_packet_info(packet: Packet) -> dict:
    """Extract key information from a packet across all layers."""
    info = {
        "src_mac": "-",
        "dst_mac": "-",
        "src_ip": "-",
        "dst_ip": "-",
        "src_port": None,
        "dst_port": None,
        "protocol": "UNKNOWN",
        "payload": "",
    }

    if packet.haslayer(Ether):
        info["src_mac"] = packet[Ether].src
        info["dst_mac"] = packet[Ether].dst

    if packet.haslayer(ARP):
        info["protocol"] = "ARP"
        info["src_ip"] = packet[ARP].psrc
        info["dst_ip"] = packet[ARP].pdst

    if packet.haslayer(IP):
        info["src_ip"] = packet[IP].src
        info["dst_ip"] = packet[IP].dst
        ip_proto = packet[IP].proto
        
        #Only set for truly unknown protocols, otherwise TCP/UDP/ICMP will override
        if ip_proto not in (1, 6, 17):
            info["protocol"] = "OTHER"
        
        # info["protocol"] = {1: "ICMP", 6: "TCP", 17: "UDP"}.get(ip_proto, "OTHER")

    if packet.haslayer(IPv6):
        info["src_ip"] = packet[IPv6].src
        info["dst_ip"] = packet[IPv6].dst
        if info["protocol"] == "UNKNOWN":
            info["protocol"] = "IPv6"

    if packet.haslayer(TCP):
        info["src_port"] = packet[TCP].sport
        info["dst_port"] = packet[TCP].dport
        info["protocol"] = "TCP"

    if packet.haslayer(UDP):
        info["src_port"] = packet[UDP].sport
        info["dst_port"] = packet[UDP].dport
        info["protocol"] = "UDP"
        if packet.haslayer(DNS):
            info["protocol"] = "DNS"

    if packet.haslayer(ICMP):
        info["protocol"] = "ICMP"

    if packet.haslayer("Raw"):
        raw_data = bytes(packet["Raw"])
        if raw_data:
            info["payload"] = format_payload(raw_data)

    return info


def display_packet(packet_info: dict, timestamp: str, count: int) -> None:
    """Display packet information in a formatted way."""
    protocol = packet_info["protocol"]
    color = PROTOCOL_COLORS.get(protocol, Colors.RESET)
    src_ip = packet_info["src_ip"]
    dst_ip = packet_info["dst_ip"]
    src_mac = packet_info["src_mac"]
    dst_mac = packet_info["dst_mac"]
    src_port = packet_info["src_port"]
    dst_port = packet_info["dst_port"]
    payload = packet_info["payload"]

    port_str = f":{src_port}->:{dst_port}" if src_port else ""
    proto_display = f"{color}{Colors.BOLD}{protocol:<8}{Colors.RESET}"

    line1 = f"[{timestamp}] #{count:<5} {proto_display} {src_ip} {Colors.GRAY}->{Colors.RESET} {dst_ip} {Colors.GRAY}{port_str}{Colors.RESET}"
    line2 = f"  {Colors.GRAY}MAC: {src_mac} -> {dst_mac}{Colors.RESET}"

    print(line1)
    print(line2)

    if payload:
        print(f"  {Colors.GRAY}Payload: {Colors.CYAN}{payload}{Colors.RESET}")


def process_packet(packet: Packet) -> None:
    """Callback function called for each captured packet."""
    global packet_count
    packet_count += 1
    timestamp = datetime.now().strftime("%H:%M:%S.%f")[:-3]
    packet_info = extract_packet_info(packet)
    display_packet(packet_info, timestamp, packet_count)


def list_interfaces() -> None:
    """List all available network interfaces."""
    print(f"\n{Colors.BOLD}Available Network Interfaces:{Colors.RESET}")
    print(f"{Colors.GRAY}{'-' * 70}{Colors.RESET}")

    try:
        ifaces = get_if_list()
        if not ifaces:
            print(f"{Colors.YELLOW}No interfaces found!{Colors.RESET}")
            return

        for i, iface in enumerate(ifaces):
            try:
                mac = get_if_hwaddr(iface)
            except (OSError, ValueError):
                mac = "N/A"

            label = iface.split("{")[0].rstrip("\\") or iface
            print(f"  [{i}] {Colors.CYAN}{label:<30}{Colors.RESET} MAC: {mac}")

        print(f"{Colors.GRAY}{'-' * 70}{Colors.RESET}")
        print(f"{Colors.GRAY}Usage: python sniffer.py -i <index> or --iface <name>{Colors.RESET}\n")

    except (OSError, RuntimeError) as e:
        print(f"{Colors.RED}Error listing interfaces: {e}{Colors.RESET}")
        sys.exit(1)


def validate_count(value: str) -> int:
    """Validate count argument."""
    try:
        count = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"Count must be an integer, got '{value}'")

    if count < 0:
        raise argparse.ArgumentTypeError(f"Count must be non-negative, got {count}")

    return count


def resolve_interface(iface_arg: Optional[str]) -> Optional[str]:
    """Resolve interface name or index to actual interface."""
    if iface_arg is None:
        return None

    try:
        idx = int(iface_arg)
        ifaces = get_if_list()
        if 0 <= idx < len(ifaces):
            return str(ifaces[idx])
        return None
    except (ValueError, IndexError):
        return iface_arg


def main() -> None:
    """Parse arguments and start packet capture."""
    global packet_count
    packet_count = 0  # Reset counter for each capture session

    parser = argparse.ArgumentParser(
        prog="sniffer.py",
        description="Basic Network Sniffer using Scapy - Capture and analyze network traffic",
        epilog="Examples:\n"
        "  python sniffer.py              Capture on all interfaces\n"
        "  python sniffer.py --list       List available interfaces\n"
        "  python sniffer.py -i 0         Capture on interface 0\n"
        "  python sniffer.py -f tcp       Capture TCP packets only\n"
        "  python sniffer.py -c 10        Capture 10 packets and exit\n"
        "  python sniffer.py -i 0 -f 'tcp port 443' -c 50",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )

    parser.add_argument(
        "-i", "--iface",
        type=str,
        help="Interface index (0, 1, ...) or name (use --list to see)"
    )
    parser.add_argument(
        "-c", "--count",
        type=validate_count,
        default=0,
        help="Number of packets to capture (0=infinite, default: 0)"
    )
    parser.add_argument(
        "-f", "--filter",
        type=str,
        help="BPF filter (e.g., 'tcp', 'udp port 53', 'host 8.8.8.8')"
    )
    parser.add_argument(
        "--list",
        action="store_true",
        help="List available interfaces and exit"
    )

    args = parser.parse_args()

    if args.list:
        list_interfaces()
        return

    iface = None
    if args.iface is not None:
        iface = resolve_interface(args.iface)
        if iface is None:
            print(f"{Colors.RED}[ERROR] Invalid interface: {args.iface}{Colors.RESET}")
            sys.exit(1)

    print(f"\n{Colors.BOLD}{Colors.CYAN}=== Basic Network Sniffer v1.0 ==={Colors.RESET}")
    print(f"    CodeAlpha Internship - Task 1")
    print(f"    Author: Abdoul Wahab Oumarou Achoura")
    print(f"{Colors.RESET}")
    print(f"  Interface : {Colors.CYAN}{iface or 'all'}{Colors.RESET}")
    print(f"  Filter    : {Colors.CYAN}{args.filter or 'none'}{Colors.RESET}")
    print(f"  Count     : {Colors.CYAN}{args.count or 'infinite'}{Colors.RESET}")
    print(f"  {Colors.GRAY}Protocols: ARP, IPv4, IPv6, ICMP, TCP, UDP, DNS{Colors.RESET}")
    print(f"  {Colors.GRAY}Press Ctrl+C to stop\n{Colors.RESET}")

    try:
        sniff(
            iface=iface,
            filter=args.filter,
            prn=process_packet,
            count=args.count,
            store=False,
        )
    except KeyboardInterrupt:
        print(f"\n{Colors.GRAY}[*] Capture stopped by user{Colors.RESET}")
    except PermissionError:
        print(f"\n{Colors.RED}[ERROR] Permission denied - run as Administrator or use sudo{Colors.RESET}")
        sys.exit(1)
    except ValueError as e:
        print(f"\n{Colors.RED}[ERROR] Invalid BPF filter: {e}{Colors.RESET}")
        sys.exit(1)
    except OSError as e:
        print(f"\n{Colors.RED}[ERROR] Network error: {e}{Colors.RESET}")
        sys.exit(1)
    except Exception as e:
        print(f"\n{Colors.RED}[ERROR] Unexpected error: {e}{Colors.RESET}")
        traceback.print_exc()
        sys.exit(1)

    print(f"{Colors.BOLD}Captured {packet_count} packets{Colors.RESET}\n")


if __name__ == "__main__":
    main()
