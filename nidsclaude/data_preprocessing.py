"""
Data preprocessing pipeline for NIDS — UNSW-NB15 Dataset.

Features selected for good manual-input interpretability and high
discriminative power across 6 attack categories + Normal traffic.

Artifacts saved to ./artifacts/:
  scaler.pkl   – fitted StandardScaler
  encoder.pkl  – fitted LabelEncoder
  proto_enc.pkl, service_enc.pkl, state_enc.pkl – categorical encoders
"""

import os
import warnings
import numpy as np
import pandas as pd
import joblib
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler, LabelEncoder

warnings.filterwarnings("ignore")

ARTIFACTS_DIR = os.path.join(os.path.dirname(__file__), "artifacts")

# ---------------------------------------------------------------------------
# Attack categories to keep (enough samples for training)
# ---------------------------------------------------------------------------
TARGET_CLASSES = ["Normal", "Generic", "Exploits", "Reconnaissance"]

# ---------------------------------------------------------------------------
# Feature columns
# Numerical — easy ranges, interpretable by humans
# Categorical — proto, service, state (encoded as integers)
# ---------------------------------------------------------------------------
CATEGORICAL_COLS = ["proto", "service", "state"]

NUMERICAL_COLS = [
    "dur",       # connection duration (seconds)
    "spkts",     # source → dest packet count
    "dpkts",     # dest → source packet count
    "sbytes",    # source → dest byte count
    "dbytes",    # dest → source byte count
    "rate",      # packets per second
    "sttl",      # source IP TTL (Normal≈31, Attacks≈254)
    "dttl",      # dest IP TTL   (Normal≈29, Attacks≈0)
    "sload",     # source bits per second load
    "dload",     # dest bits per second load
    "smean",     # mean source packet size (bytes)
    "dmean",     # mean dest packet size (bytes)
    "sinpkt",    # source inter-packet arrival time (ms)
    "dinpkt",    # dest inter-packet arrival time (ms)
    "ct_state_ttl",  # count of same state/TTL combo
    "ct_srv_src",    # connections to same service from same source
    "ct_srv_dst",    # connections to same service to same dest
]

FEATURE_COLS = CATEGORICAL_COLS + NUMERICAL_COLS   # 20 total features
LABEL_COL    = "attack_cat"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _load_file(path: str, proto_enc=None, service_enc=None, state_enc=None,
               fit: bool = False):
    df = pd.read_csv(path, low_memory=False)
    df.columns = df.columns.str.strip()
    df[LABEL_COL] = df[LABEL_COL].str.strip()
    df = df[df[LABEL_COL].isin(TARGET_CLASSES)].copy()

    # Strip categorical
    for c in CATEGORICAL_COLS:
        df[c] = df[c].astype(str).str.strip().str.lower()

    # Fit or transform categorical encoders
    if fit:
        proto_enc   = LabelEncoder().fit(df["proto"])
        service_enc = LabelEncoder().fit(df["service"])
        state_enc   = LabelEncoder().fit(df["state"])

    # Handle unseen categories gracefully
    def safe_transform(enc, series):
        known = set(enc.classes_)
        mapped = series.apply(lambda x: x if x in known else enc.classes_[0])
        return enc.transform(mapped)

    df["proto"]   = safe_transform(proto_enc,   df["proto"])
    df["service"] = safe_transform(service_enc, df["service"])
    df["state"]   = safe_transform(state_enc,   df["state"])

    return df, proto_enc, service_enc, state_enc


def _clean(df: pd.DataFrame) -> pd.DataFrame:
    df = df.replace([np.inf, -np.inf], np.nan)
    before = len(df)
    df = df.dropna(subset=FEATURE_COLS)
    dropped = before - len(df)
    if dropped:
        print(f"  Dropped {dropped:,} rows with NaN/Inf values.")
    return df


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def load_raw_data(train_path: str = "UNSW_NB15_training-set.csv",
                  test_path:  str = "UNSW_NB15_testing-set.csv"):
    """
    Load train + test CSVs, encode categoricals, clean, return combined DataFrame
    plus the three categorical encoders.
    """
    print("Loading training set …")
    train_df, proto_enc, service_enc, state_enc = _load_file(
        train_path, fit=True
    )
    print(f"  {len(train_df):,} rows after filtering to target classes")

    print("Loading test set …")
    test_df, _, _, _ = _load_file(
        test_path, proto_enc=proto_enc,
        service_enc=service_enc, state_enc=state_enc, fit=False
    )
    print(f"  {len(test_df):,} rows after filtering")

    train_df["_split"] = "train"
    test_df["_split"]  = "test"
    combined = pd.concat([train_df, test_df], ignore_index=True)
    combined = combined[FEATURE_COLS + [LABEL_COL, "_split"]]
    combined = _clean(combined)

    print(f"\nCombined dataset: {len(combined):,} rows")
    for label, cnt in combined[LABEL_COL].value_counts().items():
        print(f"  {label}: {cnt:,}")

    return combined, proto_enc, service_enc, state_enc


def build_splits(df: pd.DataFrame,
                 proto_enc, service_enc, state_enc,
                 save_artifacts: bool = True):
    """
    Scale features and encode labels, then split into train/val/test.

    Returns
    -------
    (X_train, X_val, X_test, y_train, y_val, y_test, scaler, label_encoder)
    """
    train_df = df[df["_split"] == "train"].copy()
    test_df  = df[df["_split"] == "test"].copy()

    X_all_train = train_df[FEATURE_COLS].values.astype(np.float32)
    y_raw_train = train_df[LABEL_COL].values
    X_test      = test_df[FEATURE_COLS].values.astype(np.float32)
    y_raw_test  = test_df[LABEL_COL].values

    # Encode labels
    label_enc = LabelEncoder()
    label_enc.fit(TARGET_CLASSES)
    y_all_train = label_enc.transform(y_raw_train)
    y_test      = label_enc.transform(y_raw_test)

    # Split train → train + val
    X_train, X_val, y_train, y_val = train_test_split(
        X_all_train, y_all_train,
        test_size=0.15, random_state=42, stratify=y_all_train
    )

    # Scale on training data only
    scaler  = StandardScaler()
    X_train = scaler.fit_transform(X_train).astype(np.float32)
    X_val   = scaler.transform(X_val).astype(np.float32)
    X_test  = scaler.transform(X_test).astype(np.float32)

    print(f"\nSplit — train: {len(X_train):,} | val: {len(X_val):,} | test: {len(X_test):,}")
    print("Classes:", list(label_enc.classes_))

    if save_artifacts:
        os.makedirs(ARTIFACTS_DIR, exist_ok=True)
        joblib.dump(scaler,      os.path.join(ARTIFACTS_DIR, "scaler.pkl"))
        joblib.dump(label_enc,   os.path.join(ARTIFACTS_DIR, "encoder.pkl"))
        joblib.dump(proto_enc,   os.path.join(ARTIFACTS_DIR, "proto_enc.pkl"))
        joblib.dump(service_enc, os.path.join(ARTIFACTS_DIR, "service_enc.pkl"))
        joblib.dump(state_enc,   os.path.join(ARTIFACTS_DIR, "state_enc.pkl"))
        print(f"Artifacts saved to {ARTIFACTS_DIR}/")

    return X_train, X_val, X_test, y_train, y_val, y_test, scaler, label_enc


def load_artifacts():
    """Load scaler + label encoder from ./artifacts/."""
    scaler      = joblib.load(os.path.join(ARTIFACTS_DIR, "scaler.pkl"))
    encoder     = joblib.load(os.path.join(ARTIFACTS_DIR, "encoder.pkl"))
    proto_enc   = joblib.load(os.path.join(ARTIFACTS_DIR, "proto_enc.pkl"))
    service_enc = joblib.load(os.path.join(ARTIFACTS_DIR, "service_enc.pkl"))
    state_enc   = joblib.load(os.path.join(ARTIFACTS_DIR, "state_enc.pkl"))
    return scaler, encoder, proto_enc, service_enc, state_enc


def preprocess_input(raw: np.ndarray, scaler: StandardScaler) -> np.ndarray:
    """Scale a raw feature array (shape [n,20] or [20,]) for inference."""
    arr = np.array(raw, dtype=np.float64)
    if arr.ndim == 1:
        arr = arr.reshape(1, -1)
    arr = np.nan_to_num(arr, nan=0.0, posinf=0.0, neginf=0.0)
    return scaler.transform(arr).astype(np.float32)
