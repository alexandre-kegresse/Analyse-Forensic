"""Cherche l'adresse MAC de la victime dans un dump RAM.

Principe : la RAM garde souvent des morceaux de trames réseau.
Une trame Ethernet IPv4 = MAC dest (6) + MAC source (6) + 08 00 + en-tête IP (commence par 45).
L'IP source est 12 octets après le début de l'en-tête IP, l'IP destination juste après.
On compte quelle MAC accompagne l'IP de la victime.

Usage : python trouver_mac.py memdump.mem 172.16.169.167
"""
import sys
from collections import Counter

dump, ip = sys.argv[1], sys.argv[2]
ip_b = bytes(int(x) for x in ip.split("."))
mac = lambda b: ":".join(f"{x:02x}" for x in b)

vu_source, vu_dest = Counter(), Counter()
bloc, chevauchement = 64 * 1024 * 1024, 64
with open(dump, "rb") as f:
    reste = b""
    while True:
        data = f.read(bloc)
        if not data:
            break
        buf = reste + data
        i = buf.find(b"\x08\x00\x45", 12)
        while i != -1 and i + 22 <= len(buf):
            debut = i - 12                      # début de la trame Ethernet
            ip_src, ip_dst = buf[i + 14:i + 18], buf[i + 18:i + 22]
            if ip_src == ip_b:
                vu_source[mac(buf[debut + 6:debut + 12])] += 1
            if ip_dst == ip_b:
                vu_dest[mac(buf[debut:debut + 6])] += 1
            i = buf.find(b"\x08\x00\x45", i + 1)
        reste = buf[-chevauchement:]

print(f"Trames où {ip} est la SOURCE -> MAC source trouvée :")
for m, n in vu_source.most_common(5):
    print(f"  {m}  ({n} fois)")
print(f"Trames où {ip} est la DESTINATION -> MAC destination trouvée :")
for m, n in vu_dest.most_common(5):
    print(f"  {m}  ({n} fois)")
