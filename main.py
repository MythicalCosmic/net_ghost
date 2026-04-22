from scapy.all import ARP, Ether, srp
import socket
from mac_vendor_lookup import MacLookup

mac_lookup = MacLookup()

target = "192.168.1.0/24"

arp = ARP(pdst=target)
ether = Ether(dst="ff:ff:ff:ff:ff:ff")
packet = ether / arp

result = srp(packet, timeout=2, verbose=0)[0]
for sent, received in result:
    ip = received.psrc
    mac = received.hwsrc
    try:
        name = socket.gethostbyaddr(ip)[0]
    except:
        name = "Unknown"

    try:
        vendor = mac_lookup.lookup(mac)
    except:
        vendor = "Unknown"

    print(f"{ip:15} | {mac} | {vendor} | {name}")