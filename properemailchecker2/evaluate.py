"""
PhishGuard - evaluate.py
Evaluates all 4 ML models and produces plots, ranked table, and best model.
"""

import os, json, pickle, warnings
import numpy as np
import pandas as pd
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import seaborn as sns
warnings.filterwarnings("ignore")

from sklearn.metrics import (
    accuracy_score, precision_score, recall_score, f1_score,
    roc_auc_score, classification_report, confusion_matrix, roc_curve,
)

# ── Config ────────────────────────────────────────────────────────────────────
DATA_DIR   = "data"
MODELS_DIR = "models"
PLOTS_DIR  = "plots"

os.makedirs(PLOTS_DIR, exist_ok=True)

MODEL_NAMES = ["Logistic_Regression", "Random_Forest", "SVM", "XGBoost"]

# ── Load data ─────────────────────────────────────────────────────────────────
print("Loading test data …")
X_test_raw = np.load(f"{DATA_DIR}/X_test_text.npy", allow_pickle=True)
y_test     = np.load(f"{DATA_DIR}/y_test.npy")

with open(f"{DATA_DIR}/label_encoder.pkl", "rb") as f:
    le = pickle.load(f)

with open(f"{MODELS_DIR}/tfidf.pkl", "rb") as f:
    tfidf = pickle.load(f)

X_test = tfidf.transform(X_test_raw)
class_names = le.classes_.tolist()
print(f"Classes : {class_names}")
print(f"Test set: {X_test.shape[0]} samples\n")

# ── Evaluate each model ───────────────────────────────────────────────────────
results     = []
y_probs_all = {}
y_preds_all = {}

for name in MODEL_NAMES:
    model_path = f"{MODELS_DIR}/{name}.pkl"
    if not os.path.exists(model_path):
        print(f"  WARNING: {name}.pkl not found — skipping.")
        continue

    with open(model_path, "rb") as f:
        model = pickle.load(f)

    print(f"{'='*55}")
    print(f"  Evaluating: {name}")
    print(f"{'='*55}")

    y_prob = model.predict_proba(X_test)[:, 1]
    y_pred = model.predict(X_test)

    y_probs_all[name] = y_prob
    y_preds_all[name] = y_pred

    acc  = accuracy_score(y_test, y_pred)
    prec = precision_score(y_test, y_pred, zero_division=0)
    rec  = recall_score(y_test, y_pred, zero_division=0)
    f1   = f1_score(y_test, y_pred, zero_division=0)
    auc  = roc_auc_score(y_test, y_prob)

    print(f"  Accuracy  : {acc:.4f}")
    print(f"  Precision : {prec:.4f}")
    print(f"  Recall    : {rec:.4f}")
    print(f"  F1-Score  : {f1:.4f}")
    print(f"  ROC-AUC   : {auc:.4f}")
    print(f"\n  Classification Report:")
    print(classification_report(y_test, y_pred, target_names=class_names))

    results.append({
        "Model":     name.replace("_", " "),
        "Accuracy":  round(acc,  4),
        "Precision": round(prec, 4),
        "Recall":    round(rec,  4),
        "F1-Score":  round(f1,   4),
        "ROC-AUC":   round(auc,  4),
    })

    # ── Confusion matrix ──────────────────────────────────────────────────────
    cm = confusion_matrix(y_test, y_pred)
    fig, ax = plt.subplots(figsize=(5, 4))
    sns.heatmap(
        cm, annot=True, fmt="d", cmap="Blues",
        xticklabels=class_names, yticklabels=class_names, ax=ax,
    )
    ax.set_title(f"{name.replace('_',' ')} — Confusion Matrix")
    ax.set_ylabel("True Label")
    ax.set_xlabel("Predicted Label")
    plt.tight_layout()
    plt.savefig(f"{PLOTS_DIR}/{name}_confusion_matrix.png", dpi=150)
    plt.close()
    print(f"  Saved → plots/{name}_confusion_matrix.png\n")

# ── ROC curve — all models ────────────────────────────────────────────────────
print("Generating ROC curve …")
fig, ax = plt.subplots(figsize=(8, 6))
ax.plot([0, 1], [0, 1], "k--", lw=1.2, label="Random (AUC=0.50)")
for name in y_probs_all:
    fpr, tpr, _ = roc_curve(y_test, y_probs_all[name])
    auc_val = roc_auc_score(y_test, y_probs_all[name])
    ax.plot(fpr, tpr, lw=2, label=f"{name.replace('_',' ')} (AUC={auc_val:.4f})")
ax.set_xlabel("False Positive Rate")
ax.set_ylabel("True Positive Rate")
ax.set_title("ROC Curves — All Models")
ax.legend(loc="lower right")
plt.tight_layout()
plt.savefig(f"{PLOTS_DIR}/roc_curves.png", dpi=150)
plt.close()
print("  Saved → plots/roc_curves.png")

# ── Bar chart comparison ──────────────────────────────────────────────────────
df_results = pd.DataFrame(results)
df_results.sort_values("F1-Score", ascending=False, inplace=True)
df_results.reset_index(drop=True, inplace=True)

metrics  = ["Accuracy", "Precision", "Recall", "F1-Score", "ROC-AUC"]
df_plot  = df_results.set_index("Model")[metrics]

fig, ax = plt.subplots(figsize=(10, 5))
df_plot.plot(kind="bar", ax=ax, edgecolor="white", width=0.75)
ax.set_ylim(0.85, 1.01)
ax.set_ylabel("Score")
ax.set_title("Model Comparison — All Metrics")
ax.set_xticklabels(df_plot.index, rotation=20, ha="right")
ax.legend(loc="lower right", fontsize=8)
plt.tight_layout()
plt.savefig(f"{PLOTS_DIR}/model_comparison.png", dpi=150)
plt.close()
print("  Saved → plots/model_comparison.png")

# ── Results summary ───────────────────────────────────────────────────────────
df_results.index += 1
df_results.index.name = "Rank"

print("\n" + "="*65)
print("  FINAL RANKED COMPARISON")
print("="*65)
print(df_results.to_string())

df_results.to_csv("results_summary.csv")
print("\n  Saved → results_summary.csv")

# ── Best model ────────────────────────────────────────────────────────────────
best_row  = df_results.iloc[0]
best_name = best_row["Model"].replace(" ", "_")

print("\n" + "="*65)
print(f"  BEST MODEL: {best_row['Model']}")
print(f"  F1-Score  : {best_row['F1-Score']}")
print(f"  ROC-AUC   : {best_row['ROC-AUC']}")
print("="*65)

best_cfg = {
    "best_model":      best_row["Model"],
    "best_model_path": f"models/{best_name}.pkl",
    "tfidf_path":      "models/tfidf.pkl",
    "f1":              best_row["F1-Score"],
    "roc_auc":         best_row["ROC-AUC"],
}
with open("best_model.json", "w") as f:
    json.dump(best_cfg, f, indent=2)
print("  Best model config saved → best_model.json")
print("\nEvaluation complete! Check the 'plots/' folder and results_summary.csv.")
