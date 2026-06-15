# Basic Network Sniffer

Un outil de capture et d'analyse de paquets réseau en Python utilisant **Scapy**.

## Fonctionnalités

✓ Capture des paquets réseau en temps réel  
✓ Affichage des adresses IP source/destination  
✓ Identification automatique des protocoles (TCP, UDP, ICMP, DNS, ARP)  
✓ Extraction des ports et des adresses MAC  
✓ Affichage des payloads bruts  
✓ Filtrage des paquets (BPF filters)  
✓ Sortie colorisée pour meilleure lisibilité  

## Prérequis

- **Python 3.12+**
- **Scapy 2.7.0**
- **Droits administrateur** (Windows) ou accès root (Linux/Mac)
- **Npcap** (Windows) — pour capturer les paquets

### Installation

```bash
pip install -r requirements.txt
```

## Utilisation

### Lister les interfaces disponibles
```bash
python sniffer.py --list
```

### Capturer tous les paquets
```bash
python sniffer.py
```

### Capturer sur une interface spécifique
```bash
python sniffer.py -i 0
# ou
python sniffer.py --iface "\Device\NPF_{UUID}"
```

### Capturer un nombre limité de paquets
```bash
python sniffer.py -c 10
```

### Filtrer par protocole
```bash
python sniffer.py -f tcp           # TCP uniquement
python sniffer.py -f udp           # UDP uniquement
python sniffer.py -f "tcp port 80" # HTTP
python sniffer.py -f "udp port 53" # DNS
```

### Combiner les options
```bash
python sniffer.py -i 0 -f tcp -c 50
```

## Architecture du code

```
sniffer.py
├── Imports (Scapy, stdlib)
├── ANSI Colors (C class)
├── Packet Processing (process_packet)
├── Interface Management (list_interfaces)
└── Main (argparse + sniff loop)
```

## Couches analysées

**Couche 2 (Liaison)** → Ether, ARP  
**Couche 3 (Réseau)** → IP, IPv6  
**Couche 4 (Transport)** → TCP, UDP, ICMP  
**Couche 7 (Application)** → DNS  

## Exemple de sortie

```
=== Basic Network Sniffer v1.0 ===
    CodeAlpha Internship Task 1

  Interface : all
  Filter    : none
  Count     : infinite
  Press Ctrl+C to stop

[14:32:05.123] #1
  TCP      192.168.1.100 -> 142.250.74.46 :443->:443
  MAC: f8:b5:4d:61:b4:61 -> d4:93:90:0d:e2:b8

[14:32:05.456] #2
  DNS      192.168.1.100 -> 8.8.8.8 :53925->:53
  MAC: f8:b5:4d:61:b4:61 -> d4:93:90:0d:e2:b8
  Data: www.google.com
```

## Notes

- Sur **Windows**, lancez en tant qu'**Administrateur**
- Sur **Linux/Mac**, utilisez `sudo python sniffer.py`
- Les filtres BPF suivent la syntaxe **tcpdump** standard
- La capture s'arrête avec **Ctrl+C**

## Ressources

- [Scapy Documentation](https://scapy.readthedocs.io/)
- [BPF Syntax](https://www.tcpdump.org/papers/sniffing-faq.html)
- [Wireshark Display Filters](https://wiki.wireshark.org/DisplayFilters)

---
**CodeAlpha Internship Task 1** — Basic Network Sniffer
