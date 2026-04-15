"""
Inference module — real-time (single flow) and batch (CSV file) prediction.

Real-time mode
--------------
Provide the 8 feature values as comma-separated floats:

    python predict.py --mode realtime \\
        --features "3,2,0,4000000,666666.67,9,0,3"

The order matches FEATURE_COLS in data_preprocessing.py:
    1. Flow Duration
    2. Total Fwd Packets
    3. Total Backward Packets
    4. Flow Bytes/s
    5. Flow Packets/s
    6. Packet Length Mean
    7. Packet Length Std
    8. Flow IAT Mean

Batch mode
----------
Point at a CSV that has (at minimum) the 8 feature columns.
An optional 'Label' column is used to compute accuracy when present.

    python predict.py --mode batch --input flows.csv [--output results.csv]

Interactive mode
----------------
    python predict.py --mode interactive
"""

import os
import sys
import argparse
import time
import numpy as np
import pandas as pd

from data_preprocessing import (
    FEATURE_COLS,
    TARGET_CLASSES,
    load_artifacts,
    preprocess_input,
)
from model import load_model


# ---------------------------------------------------------------------------
# Core prediction helpers
# ---------------------------------------------------------------------------

def predict_single(raw_features: list[float], model, scaler, encoder) -> dict:
    """
    Predict the class of a single network flow.

    Parameters
    ----------
    raw_features : list of 8 floats (unscaled)

    Returns
    -------
    dict with keys: predicted_class, confidence, probabilities, latency_ms
    """
    if len(raw_features) != len(FEATURE_COLS):
        raise ValueError(
            f"Expected {len(FEATURE_COLS)} features, got {len(raw_features)}. "
            f"Feature order: {FEATURE_COLS}"
        )

    t0 = time.perf_counter()
    X = preprocess_input(np.array(raw_features, dtype=np.float64), scaler)
    probs = model.predict(X, verbose=0)[0]
    latency = (time.perf_counter() - t0) * 1000  # ms

    pred_idx = int(np.argmax(probs))
    return {
        "predicted_class": encoder.classes_[pred_idx],
        "confidence":      float(probs[pred_idx]),
        "probabilities":   {cls: float(p) for cls, p in zip(encoder.classes_, probs)},
        "latency_ms":      round(latency, 3),
    }


def predict_batch(
    df: pd.DataFrame,
    model,
    scaler,
    encoder,
    batch_size: int = 2048,
) -> pd.DataFrame:
    """
    Run inference on a DataFrame that contains the 8 feature columns.

    Returns the input DataFrame with two new columns appended:
        predicted_class   – string label
        confidence        – probability of the predicted class
    """
    # Strip whitespace from column names
    df = df.copy()
    df.columns = df.columns.str.strip()

    missing = [c for c in FEATURE_COLS if c not in df.columns]
    if missing:
        raise ValueError(f"Input CSV is missing columns: {missing}")

    raw = df[FEATURE_COLS].values.astype(np.float64)
    X = preprocess_input(raw, scaler)

    t0 = time.perf_counter()
    probs = model.predict(X, batch_size=batch_size, verbose=0)
    elapsed = time.perf_counter() - t0

    pred_idx = np.argmax(probs, axis=1)
    df["predicted_class"] = encoder.classes_[pred_idx]
    df["confidence"]       = probs[np.arange(len(probs)), pred_idx].round(4)

    n = len(df)
    print(f"Batch inference complete: {n:,} flows in {elapsed:.2f}s "
          f"({n / elapsed:,.0f} flows/s)")

    return df


# ---------------------------------------------------------------------------
# Display helpers
# ---------------------------------------------------------------------------

ALERT_CLASSES = {"DoS Hulk", "DDoS", "PortScan", "DoS GoldenEye"}
_COLORS = {
    "BENIGN":         "\033[92m",   # green
    "DoS Hulk":       "\033[91m",   # red
    "DDoS":           "\033[91m",   # red
    "PortScan":       "\033[93m",   # yellow
    "DoS GoldenEye":  "\033[91m",   # red
}
_RESET = "\033[0m"


def _color(label: str, text: str) -> str:
    return f"{_COLORS.get(label, '')}{text}{_RESET}"


def print_single_result(result: dict) -> None:
    label = result["predicted_class"]
    status = "*** ALERT ***" if label in ALERT_CLASSES else "OK"
    print("\n" + "─" * 50)
    print(f"  Predicted class : {_color(label, label)}")
    print(f"  Confidence      : {result['confidence'] * 100:.2f}%")
    print(f"  Latency         : {result['latency_ms']} ms")
    print(f"  Status          : {_color(label, status)}")
    print("\n  Class probabilities:")
    for cls, prob in sorted(result["probabilities"].items(), key=lambda x: -x[1]):
        bar = "█" * int(prob * 30)
        print(f"    {cls:<20} {prob * 100:6.2f}%  {bar}")
    print("─" * 50)


def print_batch_summary(df: pd.DataFrame) -> None:
    counts = df["predicted_class"].value_counts()
    total  = len(df)
    print("\n" + "═" * 50)
    print("  BATCH PREDICTION SUMMARY")
    print("═" * 50)
    for cls, cnt in counts.items():
        pct    = cnt / total * 100
        marker = " <-- ATTACK" if cls in ALERT_CLASSES else ""
        print(f"  {cls:<22} {cnt:>8,}  ({pct:.1f}%){marker}")
    print(f"  {'TOTAL':<22} {total:>8,}")
    print("═" * 50)

    attack_total = df[df["predicted_class"].isin(ALERT_CLASSES)].shape[0]
    if attack_total:
        print(f"\n  [!] {attack_total:,} attack flows detected out of {total:,} "
              f"({attack_total / total * 100:.1f}%)")


# ---------------------------------------------------------------------------
# Mode runners
# ---------------------------------------------------------------------------

def run_realtime(features_str: str) -> None:
    try:
        raw = [float(v.strip()) for v in features_str.split(",")]
    except ValueError as exc:
        sys.exit(f"Error parsing features: {exc}")

    model   = load_model()
    scaler, encoder = load_artifacts()

    result = predict_single(raw, model, scaler, encoder)
    print_single_result(result)


def run_batch(input_path: str, output_path: str | None = None) -> None:
    if not os.path.exists(input_path):
        sys.exit(f"Input file not found: {input_path}")

    print(f"Reading {input_path} …")
    df = pd.read_csv(input_path, low_memory=False)

    model   = load_model()
    scaler, encoder = load_artifacts()

    result_df = predict_batch(df, model, scaler, encoder)
    print_batch_summary(result_df)

    # Accuracy if true labels are present
    if "Label" in result_df.columns:
        true = result_df["Label"].str.strip()
        pred = result_df["predicted_class"]
        # Only evaluate rows whose true label is in our 5 classes
        mask = true.isin(TARGET_CLASSES)
        if mask.sum() > 0:
            from sklearn.metrics import classification_report as _cr
            acc = (true[mask] == pred[mask]).mean()
            print(f"\n  Accuracy on known-class rows: {acc * 100:.2f}%")
            print(_cr(true[mask], pred[mask], labels=list(encoder.classes_)))

    if output_path:
        result_df.to_csv(output_path, index=False)
        print(f"\nResults saved → {output_path}")


def run_interactive() -> None:
    model   = load_model()
    scaler, encoder = load_artifacts()

    feature_labels = [
        "Flow Duration           (microseconds)",
        "Total Fwd Packets",
        "Total Backward Packets",
        "Flow Bytes/s",
        "Flow Packets/s",
        "Packet Length Mean      (bytes)",
        "Packet Length Std       (bytes)",
        "Flow IAT Mean           (microseconds)",
    ]

    print("\nNIDS — Interactive Real-Time Mode")
    print("Enter feature values one by one, or type 'q' to quit.\n")

    while True:
        print("─" * 50)
        raw = []
        cancelled = False
        for i, label in enumerate(feature_labels, 1):
            val = input(f"  [{i}/8] {label}: ").strip()
            if val.lower() in ("q", "quit", "exit"):
                cancelled = True
                break
            try:
                raw.append(float(val))
            except ValueError:
                print(f"  Invalid value '{val}' — aborting this flow.")
                cancelled = True
                break

        if cancelled:
            break

        result = predict_single(raw, model, scaler, encoder)
        print_single_result(result)
        print()

    print("Exiting interactive mode.")


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="NIDS inference — real-time, batch, or interactive",
        formatter_class=argparse.RawTextHelpFormatter,
    )
    parser.add_argument(
        "--mode",
        choices=["realtime", "batch", "interactive"],
        default="interactive",
        help=(
            "realtime    : pass 8 comma-separated values via --features\n"
            "batch       : predict over a CSV file via --input\n"
            "interactive : enter values one at a time (default)"
        ),
    )
    parser.add_argument(
        "--features",
        type=str,
        help="Comma-separated feature values for realtime mode",
    )
    parser.add_argument(
        "--input",
        type=str,
        help="Input CSV path for batch mode",
    )
    parser.add_argument(
        "--output",
        type=str,
        default=None,
        help="Output CSV path for batch results (optional)",
    )
    args = parser.parse_args()

    if args.mode == "realtime":
        if not args.features:
            parser.error("--features is required for realtime mode")
        run_realtime(args.features)

    elif args.mode == "batch":
        if not args.input:
            parser.error("--input is required for batch mode")
        run_batch(args.input, args.output)

    else:
        run_interactive()
