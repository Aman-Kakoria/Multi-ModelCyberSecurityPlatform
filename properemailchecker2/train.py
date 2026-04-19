"""
PhishGuard - train.py
Trains 4 ML models: Logistic Regression, Random Forest, XGBoost, SVM
using TF-IDF features.
"""

import os, pickle
import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.ensemble import RandomForestClassifier
from sklearn.svm import LinearSVC
from sklearn.calibration import CalibratedClassifierCV
from xgboost import XGBClassifier
from sklearn.utils.class_weight import compute_class_weight

# ── Config ────────────────────────────────────────────────────────────────────
DATA_DIR   = "data"
MODELS_DIR = "models"
RANDOM_SEED = 42

os.makedirs(MODELS_DIR, exist_ok=True)

# ── Load cleaned text arrays saved by preprocess.py ──────────────────────────
print("Loading preprocessed data …")
X_train_raw = np.load(f"{DATA_DIR}/X_train_text.npy", allow_pickle=True)
X_test_raw  = np.load(f"{DATA_DIR}/X_test_text.npy",  allow_pickle=True)
y_train     = np.load(f"{DATA_DIR}/y_train.npy")
y_test      = np.load(f"{DATA_DIR}/y_test.npy")

print(f"  Train samples : {len(X_train_raw)}")
print(f"  Test  samples : {len(X_test_raw)}")

# ── TF-IDF Vectorization ──────────────────────────────────────────────────────
print("\nFitting TF-IDF vectorizer …")
tfidf = TfidfVectorizer(
    max_features=50_000,
    ngram_range=(1, 2),      # unigrams + bigrams
    sublinear_tf=True,       # apply log normalization
    min_df=2,                # ignore very rare terms
    strip_accents="unicode",
)
X_train = tfidf.fit_transform(X_train_raw)
X_test  = tfidf.transform(X_test_raw)

print(f"  TF-IDF shape  : {X_train.shape}")

with open(f"{MODELS_DIR}/tfidf.pkl", "wb") as f:
    pickle.dump(tfidf, f)
print("  Saved tfidf.pkl")

# ── Class weights ─────────────────────────────────────────────────────────────
classes = np.unique(y_train)
cw      = compute_class_weight("balanced", classes=classes, y=y_train)
cw_dict = dict(zip(classes.astype(int), cw))
print(f"\nClass weights: {cw_dict}")

# ── Model definitions ─────────────────────────────────────────────────────────
MODELS = {
    "Logistic_Regression": LogisticRegression(
        C=1.0,
        max_iter=1000,
        class_weight="balanced",
        solver="lbfgs",
        random_state=RANDOM_SEED,
    ),
    "Random_Forest": RandomForestClassifier(
        n_estimators=300,
        max_depth=None,
        min_samples_leaf=2,
        class_weight="balanced",
        n_jobs=-1,
        random_state=RANDOM_SEED,
    ),
    "SVM": CalibratedClassifierCV(          # wraps LinearSVC to get predict_proba
        LinearSVC(
            C=0.5,
            max_iter=2000,
            class_weight="balanced",
            random_state=RANDOM_SEED,
        ),
        cv=3,
    ),
    "XGBoost": XGBClassifier(
        n_estimators=300,
        max_depth=6,
        learning_rate=0.1,
        subsample=0.8,
        colsample_bytree=0.8,
        scale_pos_weight=cw[1] / cw[0],    # handles imbalance
        eval_metric="logloss",
        random_state=RANDOM_SEED,
        n_jobs=-1,
        verbosity=0,
    ),
}

# ── Training loop ─────────────────────────────────────────────────────────────
for name, model in MODELS.items():
    print(f"\n{'='*55}")
    print(f"  Training: {name}")
    print(f"{'='*55}")

    model.fit(X_train, y_train)

    with open(f"{MODELS_DIR}/{name}.pkl", "wb") as f:
        pickle.dump(model, f)

    print(f"  Saved {name}.pkl")

print("\nAll models trained and saved to 'models/'")
print("Run evaluate.py to compare results.")
