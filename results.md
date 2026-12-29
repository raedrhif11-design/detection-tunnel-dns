# Resultats - detection de tunnel DNS

Jeu de donnees : 32000 requetes (20000 normales, 12000 tunnel)


## A. Split classique 80/20

Train : 25600 requetes - Test : 6400 requetes

| Detecteur | Precision | Recall | F1 | Taux faux positifs | FP | FN |
|---|---|---|---|---|---|---|
| Regle (entropie>4 et sous-domaine>30) | 0.957 | 0.458 | 0.620 | 1.25% | 50 | 1300 |
| Logistic regression | 0.992 | 0.998 | 0.995 | 0.47% | 19 | 5 |
| Random forest (tuned) | 0.998 | 1.000 | 0.999 | 0.10% | 4 | 1 |

## B. Generalisation : test sur base64url (jamais vue a l'entrainement)

Train : 24000 requetes - Test : 8000 requetes

| Detecteur | Precision | Recall | F1 | Taux faux positifs | FP | FN |
|---|---|---|---|---|---|---|
| Regle (entropie>4 et sous-domaine>30) | 0.979 | 0.587 | 0.734 | 1.25% | 50 | 1653 |
| Logistic regression | 0.998 | 0.962 | 0.979 | 0.22% | 9 | 153 |
| Random forest (tuned) | 1.000 | 0.893 | 0.943 | 0.03% | 1 | 427 |

## Features les plus utiles (Random forest)

- longest_label : 0.310
- total_length : 0.232
- subdomain_length : 0.189
- num_labels : 0.100
- digit_ratio : 0.061

## Exemples de faux positifs (domaines normaux signales)

- `27f19c7c68e3eadf7756fb7efdb661dd8909acf9.ipv4.cws.conviva.com`

Modele final sauvegarde : models/dns_rf.joblib (params {'max_depth': 8, 'n_estimators': 100})