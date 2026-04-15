"""
Training pipeline for the NIDS Keras classifier — UNSW-NB15 Dataset.

Usage:
    python train.py [--epochs N] [--batch-size N]

Outputs written to ./artifacts/:
    nids_model.keras        – best checkpoint
    scaler.pkl              – StandardScaler
    encoder.pkl             – LabelEncoder
    proto_enc.pkl           – protocol LabelEncoder
    service_enc.pkl         – service LabelEncoder
    state_enc.pkl           – state LabelEncoder
    training_history.png
    confusion_matrix.png
    classification_report.txt
"""

import os
import argparse
import numpy as np
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import seaborn as sns

from sklearn.utils.class_weight import compute_class_weight
from sklearn.metrics import classification_report, confusion_matrix, accuracy_score

from data_preprocessing import load_raw_data, build_splits, TARGET_CLASSES
from model import build_model, save_model, get_callbacks, ARTIFACTS_DIR


def _plot_history(history, out_dir):
    fig, axes = plt.subplots(1, 2, figsize=(12, 4))
    axes[0].plot(history.history["loss"],     label="Train loss")
    axes[0].plot(history.history["val_loss"], label="Val loss")
    axes[0].set_title("Loss"); axes[0].set_xlabel("Epoch"); axes[0].legend()

    axes[1].plot(history.history["accuracy"],     label="Train acc")
    axes[1].plot(history.history["val_accuracy"], label="Val acc")
    axes[1].set_title("Accuracy"); axes[1].set_xlabel("Epoch"); axes[1].legend()

    plt.tight_layout()
    path = os.path.join(out_dir, "training_history.png")
    plt.savefig(path, dpi=120); plt.close()
    print(f"Training history → {path}")


def _plot_confusion(y_true, y_pred, class_names, out_dir):
    cm      = confusion_matrix(y_true, y_pred)
    cm_norm = cm.astype(float) / cm.sum(axis=1, keepdims=True)

    fig, ax = plt.subplots(figsize=(9, 7))
    sns.heatmap(cm_norm, annot=True, fmt=".2f", cmap="Blues",
                xticklabels=class_names, yticklabels=class_names, ax=ax)
    ax.set_title("Confusion Matrix (normalised)")
    ax.set_ylabel("True label"); ax.set_xlabel("Predicted label")
    plt.tight_layout()
    path = os.path.join(out_dir, "confusion_matrix.png")
    plt.savefig(path, dpi=120); plt.close()
    print(f"Confusion matrix → {path}")


def train(epochs=50, batch_size=1024, learning_rate=1e-3):
    os.makedirs(ARTIFACTS_DIR, exist_ok=True)

    print("=" * 60)
    print("STEP 1 — Loading UNSW-NB15 data")
    print("=" * 60)
    df, proto_enc, service_enc, state_enc = load_raw_data()

    print("\n" + "=" * 60)
    print("STEP 2 — Building splits & scaling")
    print("=" * 60)
    X_train, X_val, X_test, y_train, y_val, y_test, scaler, encoder = build_splits(
        df, proto_enc, service_enc, state_enc
    )

    # Class weights for imbalance
    classes = np.unique(y_train)
    weights = compute_class_weight("balanced", classes=classes, y=y_train)
    cw      = dict(zip(classes.tolist(), weights.tolist()))
    print("\nClass weights:", {encoder.classes_[k]: f"{v:.3f}" for k, v in cw.items()})

    print("\n" + "=" * 60)
    print("STEP 3 — Building model")
    print("=" * 60)
    model = build_model(learning_rate=learning_rate)
    model.summary()

    print("\n" + "=" * 60)
    print("STEP 4 — Training")
    print("=" * 60)
    history = model.fit(
        X_train, y_train,
        validation_data=(X_val, y_val),
        epochs=epochs,
        batch_size=batch_size,
        class_weight=cw,
        callbacks=get_callbacks(patience=10),
        verbose=1,
    )

    print("\n" + "=" * 60)
    print("STEP 5 — Evaluation")
    print("=" * 60)
    y_pred = np.argmax(model.predict(X_test, batch_size=batch_size, verbose=0), axis=1)
    acc    = accuracy_score(y_test, y_pred)
    report = classification_report(y_test, y_pred, target_names=list(encoder.classes_))

    print(f"Test accuracy: {acc * 100:.2f}%\n")
    print(report)

    report_path = os.path.join(ARTIFACTS_DIR, "classification_report.txt")
    with open(report_path, "w") as f:
        f.write(f"Test accuracy: {acc * 100:.2f}%\n\n")
        f.write(report)

    save_model(model)
    _plot_history(history, ARTIFACTS_DIR)
    _plot_confusion(y_test, y_pred, list(encoder.classes_), ARTIFACTS_DIR)

    print("\nTraining complete.")
    return {"accuracy": acc, "report": report}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Train NIDS on UNSW-NB15")
    parser.add_argument("--epochs",     type=int,   default=50,   help="Max epochs")
    parser.add_argument("--batch-size", type=int,   default=1024, help="Batch size")
    parser.add_argument("--lr",         type=float, default=1e-3, help="Learning rate")
    args = parser.parse_args()
    train(epochs=args.epochs, batch_size=args.batch_size, learning_rate=args.lr)
