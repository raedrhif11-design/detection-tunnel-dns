"""Entraine et evalue les detecteurs. Ecrit les resultats dans results.md.

Trois detecteurs compares :
  1. Regle simple (baseline) : entropie > 4.0 ET sous-domaine > 30 caracteres
  2. Regression logistique
  3. Random Forest
Deux evaluations :
  A. Split classique 80/20 (toutes techniques melangees)
  B. Generalisation : entrainement sur base32 + hex, test sur base64url JAMAIS VUE
     -> la vraie question : le modele detecte-t-il une technique nouvelle ?
"""
import sys
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import confusion_matrix, f1_score, precision_score, recall_score
from sklearn.model_selection import GridSearchCV, train_test_split
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

sys.path.insert(0, str(Path(__file__).resolve().parent))
from features import FEATURE_NAMES, extract_features

ROOT = Path(__file__).resolve().parent.parent
df = pd.read_csv(ROOT / "data" / "dns_queries.csv")
X = np.array([extract_features(q) for q in df["qname"]])
y = df["label"].to_numpy()
tech = df["technique"].to_numpy()
ENT, SUBLEN = FEATURE_NAMES.index("entropy"), FEATURE_NAMES.index("subdomain_length")

lines = [f"# Resultats - detection de tunnel DNS\n",
         f"Jeu de donnees : {len(df)} requetes ({(y == 0).sum()} normales, {(y == 1).sum()} tunnel)\n"]


def metrics(y_true, y_pred):
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    return {"precision": precision_score(y_true, y_pred, zero_division=0),
            "recall": recall_score(y_true, y_pred, zero_division=0),
            "f1": f1_score(y_true, y_pred, zero_division=0),
            "false_pos_rate": fp / max(fp + tn, 1), "FP": fp, "FN": fn}


def rule(Xs):
    return ((Xs[:, ENT] > 4.0) & (Xs[:, SUBLEN] > 30)).astype(int)


def models():
    return {
        "Logistic regression": make_pipeline(StandardScaler(), LogisticRegression(max_iter=2000)),
        "Random forest (tuned)": GridSearchCV(
            RandomForestClassifier(random_state=42, n_jobs=-1),
            {"n_estimators": [100, 200], "max_depth": [8, None]}, scoring="f1", cv=3),
    }


def evaluate(title, Xtr, ytr, Xte, yte):
    lines.append(f"\n## {title}\n")
    lines.append(f"Train : {len(ytr)} requetes - Test : {len(yte)} requetes\n")
    lines.append("| Detecteur | Precision | Recall | F1 | Taux faux positifs | FP | FN |")
    lines.append("|---|---|---|---|---|---|---|")
    results = {"Regle (entropie>4 et sous-domaine>30)": metrics(yte, rule(Xte))}
    fitted = {}
    for name, m in models().items():
        m.fit(Xtr, ytr)
        results[name] = metrics(yte, m.predict(Xte))
        fitted[name] = m
    for name, r in results.items():
        lines.append(f"| {name} | {r['precision']:.3f} | {r['recall']:.3f} | {r['f1']:.3f} "
                     f"| {r['false_pos_rate']:.2%} | {r['FP']} | {r['FN']} |")
    return fitted


# A. split classique
Xtr, Xte, ytr, yte = train_test_split(X, y, test_size=0.2, random_state=42, stratify=y)
evaluate("A. Split classique 80/20", Xtr, ytr, Xte, yte)

# B. technique jamais vue
normal_idx = np.where(tech == "normal")[0]
rng = np.random.default_rng(42)
rng.shuffle(normal_idx)
cut = int(0.8 * len(normal_idx))
train_idx = np.concatenate([normal_idx[:cut], np.where(np.isin(tech, ["base32", "hex"]))[0]])
test_idx = np.concatenate([normal_idx[cut:], np.where(tech == "base64url")[0]])
fitted = evaluate("B. Generalisation : test sur base64url (jamais vue a l'entrainement)",
                  X[train_idx], y[train_idx], X[test_idx], y[test_idx])

# importance des features (random forest de l'experience B)
rf = fitted["Random forest (tuned)"].best_estimator_
lines.append("\n## Features les plus utiles (Random forest)\n")
for name, imp in sorted(zip(FEATURE_NAMES, rf.feature_importances_), key=lambda t: -t[1])[:5]:
    lines.append(f"- {name} : {imp:.3f}")

# exemples de faux positifs : des domaines normaux que le modele prend pour du tunnel
pred = rf.predict(X[test_idx])
fp = [df["qname"].iloc[i] for i, p in zip(test_idx, pred) if p == 1 and y[i] == 0][:8]
lines.append("\n## Exemples de faux positifs (domaines normaux signales)\n")
lines += [f"- `{q}`" for q in fp] or ["- aucun"]

# modele final : entraine sur TOUT, sauvegarde pour la detection
final = RandomForestClassifier(random_state=42, n_jobs=-1, **fitted["Random forest (tuned)"].best_params_)
final.fit(X, y)
(ROOT / "models").mkdir(exist_ok=True)
joblib.dump(final, ROOT / "models" / "dns_rf.joblib")
lines.append(f"\nModele final sauvegarde : models/dns_rf.joblib (params {fitted['Random forest (tuned)'].best_params_})")

(ROOT / "results.md").write_text("\n".join(lines), encoding="utf-8")
print("\n".join(lines))
