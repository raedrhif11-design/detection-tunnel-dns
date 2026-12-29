# DNS Tunnelling and Data Exfiltration Detection

Detects data hidden in DNS queries, the technique used by tools such as iodine or dnscat2.

## Results

Test on base64url, an encoding **never seen in training** (8,000 queries):

| Detector | Precision | Recall | F1 | False positive rate |
|---|---|---|---|---|
| Rule (entropy > 4 and subdomain > 30 characters) | 0.979 | 0.587 | 0.734 | 1.25% |
| **Logistic regression** | **0.998** | **0.962** | **0.979** | **0.22%** |
| Random forest (tuned) | 1.000 | 0.893 | 0.943 | 0.03% |

On a classic 80/20 split, both models look near-perfect (F1 above 0.99). The unseen encoding is the more useful test: there, the simpler logistic regression finds more tunnel queries than the random forest. All figures are in `results.md`.

## How it works

1. `src/build_dataset.py` builds 32,000 queries: 20,000 real domain names (Tranco list) and 12,000 tunnel queries from a simulator that encodes files in base32, hex and base64url.
2. `src/features.py` computes 10 features, such as length, longest label, Shannon entropy and digit ratio.
3. `src/train.py` compares the three detectors and saves a random forest trained on all the data.
4. `src/detect_pcap.py` reads a `.pcap` file with Scapy and raises an alert when a domain receives at least 5 suspicious queries.
5. `src/sniff_live.py` scores live DNS traffic (administrator rights and Npcap needed on Windows).

## Run

On Windows, run `run_all.bat`. It installs the dependencies, builds the data, trains the models and analyses a demo capture.

## Limits

- The tunnel traffic is simulated, and the normal traffic comes from a list of domains, not from a real network.
- The demo capture uses queries from the training data. It shows how the tool works, not how accurate it is.
- The saved model is the random forest, which has fewer false positives but missed more of the unseen encoding.
