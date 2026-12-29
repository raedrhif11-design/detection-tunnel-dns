"""Caracteristiques (features) calculees sur un nom de domaine DNS.

Idee : un tunnel DNS cache des donnees encodees (base32, hex, base64) dans les
sous-domaines -> ils sont LONGS, ALEATOIRES (entropie elevee) et pleins de chiffres.
"""
import math
from collections import Counter

FEATURE_NAMES = [
    "total_length", "subdomain_length", "num_labels", "longest_label",
    "entropy", "digit_ratio", "vowel_ratio", "unique_char_ratio",
    "hex_only", "non_alnum_ratio",
]
VOWELS = set("aeiouy")


def shannon_entropy(text: str) -> float:
    """Entropie de Shannon en bits par caractere (0 = repetitif, ~5 = aleatoire)."""
    if not text:
        return 0.0
    n = len(text)
    return -sum(c / n * math.log2(c / n) for c in Counter(text).values())


def split_domain(qname: str):
    """'a1b2.c3.evil.com.' -> ('a1b2.c3', 'evil.com') (approximation : 2 derniers labels)."""
    labels = [l for l in qname.lower().strip(".").split(".") if l]
    return ".".join(labels[:-2]), ".".join(labels[-2:])


def extract_features(qname: str) -> list:
    sub, _ = split_domain(qname)
    labels = sub.split(".") if sub else []
    chars = sub.replace(".", "")
    n = max(len(chars), 1)
    return [
        len(qname.strip(".")),
        len(sub),
        len(labels),
        max((len(l) for l in labels), default=0),
        shannon_entropy(chars),
        sum(c.isdigit() for c in chars) / n,
        sum(c in VOWELS for c in chars) / n,
        len(set(chars)) / n,
        int(bool(chars) and all(c in "0123456789abcdef" for c in chars) and len(chars) >= 16),
        sum(not c.isalnum() for c in chars) / n,
    ]
