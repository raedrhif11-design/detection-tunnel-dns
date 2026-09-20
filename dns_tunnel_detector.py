import math
import sys
from scapy.all import sniff, DNS, DNSQR

def calculate_shannon_entropy(domain_str: str) -> float:
    """Calcule l'entropie de Shannon sur le sous-domaine pour déceler du chiffrement ou de l'encodage (Base64, Hex)."""
    if not domain_str:
        return 0.0
    probabilities = [float(domain_str.count(c)) / len(domain_str) for c in dict.fromkeys(list(domain_str))]
    return -sum([p * math.log(p) / math.log(2.0) for p in probabilities])

def analyze_dns_query(packet):
    """Callback de parsing et d'analyse en temps réel de chaque requête DNS."""
    if packet.haslayer(DNS) and packet.haslayer(DNSQR):
        query = packet[DNSQR].qname.decode('utf-8', errors='ignore').rstrip('.')
        parts = query.split('.')
        
        subdomain_payload = parts[0] if len(parts) > 2 else ""
        entropy = calculate_shannon_entropy(subdomain_payload)
        sub_len = len(subdomain_payload)
        num_digits = sum(c.isdigit() for c in subdomain_payload)
        digit_ratio = (num_digits / sub_len) if sub_len > 0 else 0.0

        is_suspicious = (sub_len > 30 and entropy > 3.8) or (digit_ratio > 0.5 and sub_len > 20)

        if is_suspicious:
            print(f"[🚨 ALERTE EXFILTRATION DNS] Domaine suspect : {query}")
            print(f"    └── Longueur: {sub_len} car. | Entropie: {entropy:.2f} | Ratio numérique: {digit_ratio:.2f}\n")
        else:
            print(f"[✓ DNS Légitime] {query} (Entropie: {entropy:.2f})")

def main():
    print("=" * 65)
    print(" 🛡️  SURVEILLANCE RÉSEAU : DÉTECTION DE TUNNELS & EXFILTRATION DNS")
    print("=" * 65)
    print("[*] Écoute passive sur le port UDP 53 (Arrêt : Ctrl+C)...\n")
    try:
        sniff(filter="udp port 53", prn=analyze_dns_query, store=0)
    except PermissionError:
        print("[!] Erreur : Exécutez le script avec sudo pour capturer les paquets.")
        sys.exit(1)

if __name__ == '__main__':
    main()
