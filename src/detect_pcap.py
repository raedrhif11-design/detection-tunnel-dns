"""Lit une capture .pcap avec Scapy, analyse chaque requete DNS et leve des alertes.

Usage : python src/detect_pcap.py data/demo.pcap
Une alerte = un domaine qui recoit beaucoup de requetes suspectes (pas une requete isolee),
ce qui reduit les faux positifs.
"""
import sys
from collections import Counter
from pathlib import Path

import joblib
from scapy.all import DNSQR, rdpcap

sys.path.insert(0, str(Path(__file__).resolve().parent))
from features import extract_features, split_domain

ROOT = Path(__file__).resolve().parent.parent
ALERT_THRESHOLD = 5        # requetes suspectes vers le meme domaine avant alerte

model = joblib.load(ROOT / "models" / "dns_rf.joblib")
pcap = sys.argv[1] if len(sys.argv) > 1 else str(ROOT / "data" / "demo.pcap")
qnames = [p[DNSQR].qname.decode(errors="ignore") for p in rdpcap(pcap) if p.haslayer(DNSQR)]

suspicious = Counter()
for q in qnames:
    proba = model.predict_proba([extract_features(q)])[0][1]
    if proba > 0.5:
        suspicious[split_domain(q)[1]] += 1

print(f"{len(qnames)} requetes DNS analysees dans {pcap}")
print(f"{sum(suspicious.values())} requetes suspectes\n")
for domain, n in suspicious.most_common():
    tag = "ALERTE" if n >= ALERT_THRESHOLD else "info  "
    print(f"[{tag}] {domain:30s} {n} requetes suspectes")
