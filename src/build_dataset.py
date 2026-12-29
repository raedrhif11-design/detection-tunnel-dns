"""Construit le jeu de donnees.

- NORMAL  : vrais noms de domaine (avec sous-domaines) de la liste Tranco
            (classement des sites les plus visites, tranco-list.eu).
- TUNNEL  : requetes generees par un simulateur d'exfiltration qui encode de VRAIS
            fichiers (les sources de la bibliotheque standard Python) comme le font
            les outils reels : base32 (style iodine), hex (style dnscat2), base64url.
            Chaque technique utilise son propre domaine d'attaquant.
"""
import base64
import io
import random
import sysconfig
import urllib.request
import zipfile
from pathlib import Path

import pandas as pd

random.seed(42)
DATA = Path(__file__).resolve().parent.parent / "data"
DATA.mkdir(exist_ok=True)
TRANCO_URL = "https://tranco-list.eu/top-1m-incl-subdomains.csv.zip"
N_NORMAL = 20000
N_PER_ENCODING = 4000

ATTACKER_DOMAINS = {
    "base32": ["t.cdn-sync.net", "x.updatecheck.org"],
    "hex": ["d.analytics-pixel.com", "m.statspipe.io"],
    "base64url": ["q.metricsflow.net", "s.edgecache-api.com"],
}


def load_normal():
    print(f"Telechargement de la liste Tranco ({TRANCO_URL})...")
    req = urllib.request.Request(TRANCO_URL, headers={"User-Agent": "Mozilla/5.0"})
    raw = urllib.request.urlopen(req, timeout=120).read()
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        df = pd.read_csv(z.open(z.namelist()[0]), header=None, names=["rank", "domain"])
    # on garde un melange du haut et du bas du classement (sites connus ET obscurs)
    domains = df["domain"].astype(str).sample(N_NORMAL, random_state=42).tolist()
    print(f"  {len(domains)} domaines normaux")
    return domains


def payload_stream():
    """Octets de vrais fichiers (sources Python) = les 'donnees volees'."""
    files = sorted(Path(sysconfig.get_paths()["stdlib"]).glob("*.py"))
    for f in files:
        yield f.read_bytes()


def encode(chunk: bytes, how: str) -> str:
    if how == "base32":
        return base64.b32encode(chunk).decode().rstrip("=").lower()
    if how == "hex":
        return chunk.hex()
    return base64.urlsafe_b64encode(chunk).decode().rstrip("=")


def tunnel_queries(how: str, n: int):
    out, seq = [], 0
    for data in payload_stream():
        pos = 0
        while pos < len(data) and len(out) < n:
            size = random.randint(12, 45)                 # octets par requete
            enc = encode(data[pos:pos + size], how)
            pos += size
            labels = [enc[i:i + 63] for i in range(0, len(enc), 63)]   # label DNS <= 63 car.
            if random.random() < 0.5:                     # certains outils ajoutent un compteur
                labels.insert(0, f"{seq:04x}")
            seq += 1
            out.append(".".join(labels + [random.choice(ATTACKER_DOMAINS[how])]))
        if len(out) >= n:
            break
    return out


if __name__ == "__main__":
    rows = [{"qname": d, "label": 0, "technique": "normal"} for d in load_normal()]
    for how in ATTACKER_DOMAINS:
        q = tunnel_queries(how, N_PER_ENCODING)
        rows += [{"qname": x, "label": 1, "technique": how} for x in q]
        print(f"  {len(q)} requetes tunnel ({how})")
    df = pd.DataFrame(rows).sample(frac=1, random_state=42)
    df.to_csv(DATA / "dns_queries.csv", index=False)
    print(f"Jeu de donnees : {len(df)} requetes -> data/dns_queries.csv")
    print(df["technique"].value_counts().to_string())
