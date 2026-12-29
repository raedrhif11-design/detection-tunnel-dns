"""Cree data/demo.pcap : une capture reseau de demo melant trafic DNS normal
et une exfiltration base64url, pour tester detect_pcap.py sans attaque reelle."""
import random
from pathlib import Path

import pandas as pd
from scapy.all import DNS, DNSQR, IP, UDP, wrpcap

random.seed(7)
ROOT = Path(__file__).resolve().parent.parent
df = pd.read_csv(ROOT / "data" / "dns_queries.csv")
normal = df[df.technique == "normal"].qname.sample(200, random_state=7).tolist()
tunnel = df[df.technique == "base64url"].qname.head(60).tolist()
queries = normal + tunnel
random.shuffle(queries)

pkts = [IP(src="192.168.1.23", dst="192.168.1.1") / UDP(sport=random.randint(1024, 65535), dport=53)
        / DNS(rd=1, qd=DNSQR(qname=q)) for q in queries]
wrpcap(str(ROOT / "data" / "demo.pcap"), pkts)
print(f"data/demo.pcap : {len(normal)} requetes normales + {len(tunnel)} requetes tunnel")
