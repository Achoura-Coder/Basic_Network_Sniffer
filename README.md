# Basic Network Sniffer

A Python-based network packet capture and analysis tool built with **Scapy**.

## Features

✓ Real-time network packet capture  
✓ Display source/destination IP addresses  
✓ Automatic protocol identification (TCP, UDP, ICMP, DNS, ARP)  
✓ Port and MAC address extraction  
✓ Raw payload display  
✓ Packet filtering (BPF filters)  
✓ Colorized output for better readability  

## Requirements

- **Python 3.12+**
- **Scapy 2.7.0**
- **Administrator privileges** (Windows) or root access (Linux/Mac)
- **Npcap** (Windows) — required for packet capture

### Installation

```bash
pip install -r requirements.txt
```

## Usage

### List available interfaces
```bash
python sniffer.py --list
```

### Capture all packets
```bash
python sniffer.py
```

### Capture on a specific interface
```bash
python sniffer.py -i 0
# or
python sniffer.py --iface "\Device\NPF_{UUID}"
```

### Capture a limited number of packets
```bash
python sniffer.py -c 10
```

### Filter by protocol
```bash
python sniffer.py -f tcp           # TCP only
python sniffer.py -f udp           # UDP only
python sniffer.py -f "tcp port 80" # HTTP
python sniffer.py -f "udp port 53" # DNS
```

### Combine options
```bash
python sniffer.py -i 0 -f tcp -c 50
```

## Code Architecture