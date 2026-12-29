"""Detection en temps reel sur la carte reseau (necessite Npcap sous Windows : npcap.com).
Lancer en administrateur :  python src/sniff_live.py
"""
import sys
from pathlib import Path

import joblib
from scapy.all import DNSQR, sniff

sys.path.insert(0, str(Path(__file__).resolve().parent))
from features import extract_features

model = joblib.load(Path(__file__).resolve().parent.parent / "models" / "dns_rf.joblib")


def check(pkt):
    if pkt.haslayer(DNSQR):
        q = pkt[DNSQR].qname.decode(errors="ignore")
        p = model.predict_proba([extract_features(q)])[0][1]
        print(f"{'SUSPECT' if p > 0.5 else 'ok     '} {p:.2f}  {q}")


print("Ecoute du trafic DNS (Ctrl+C pour arreter)...")
sniff(filter="udp port 53", prn=check, store=False)
