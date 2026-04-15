"""
Keras model definition for the NIDS classifier — UNSW-NB15 Dataset.

Architecture
------------
Input(20)
  → Dense(256, relu) → BatchNormalization → Dropout(0.3)
  → Dense(128, relu) → BatchNormalization → Dropout(0.2)
  → Dense(64,  relu) → BatchNormalization → Dropout(0.1)
  → Dense(6,  softmax)

The model is saved to / loaded from ./artifacts/nids_model.keras.
"""

import os
import numpy as np
import tensorflow as tf
from tensorflow import keras
from tensorflow.keras import layers

ARTIFACTS_DIR = os.path.join(os.path.dirname(__file__), "artifacts")
MODEL_PATH    = os.path.join(ARTIFACTS_DIR, "nids_model.keras")

NUM_FEATURES = 20   # 3 categorical (encoded) + 17 numerical
NUM_CLASSES  = 4    # Normal, Generic, Exploits, Reconnaissance


def build_model(learning_rate: float = 1e-3) -> keras.Model:
    """
    Construct and compile the NIDS feed-forward network.

    Parameters
    ----------
    learning_rate : float
        Initial Adam learning rate.

    Returns
    -------
    Compiled keras.Model
    """
    inputs = keras.Input(shape=(NUM_FEATURES,), name="flow_features")

    x = layers.Dense(256, activation="relu", name="dense_1")(inputs)
    x = layers.BatchNormalization(name="bn_1")(x)
    x = layers.Dropout(0.3, name="drop_1")(x)

    x = layers.Dense(128, activation="relu", name="dense_2")(x)
    x = layers.BatchNormalization(name="bn_2")(x)
    x = layers.Dropout(0.2, name="drop_2")(x)

    x = layers.Dense(64, activation="relu", name="dense_3")(x)
    x = layers.BatchNormalization(name="bn_3")(x)
    x = layers.Dropout(0.1, name="drop_3")(x)

    outputs = layers.Dense(NUM_CLASSES, activation="softmax", name="predictions")(x)

    model = keras.Model(inputs=inputs, outputs=outputs, name="NIDS_Classifier")

    model.compile(
        optimizer=keras.optimizers.Adam(learning_rate=learning_rate),
        loss="sparse_categorical_crossentropy",
        metrics=["accuracy"],
    )
    return model


def save_model(model: keras.Model) -> None:
    os.makedirs(ARTIFACTS_DIR, exist_ok=True)
    model.save(MODEL_PATH)
    print(f"Model saved → {MODEL_PATH}")


def load_model() -> keras.Model:
    if not os.path.exists(MODEL_PATH):
        raise FileNotFoundError(
            f"No saved model found at {MODEL_PATH}. Run 'python main.py train' first."
        )
    model = keras.models.load_model(MODEL_PATH)
    print(f"Model loaded from {MODEL_PATH}")
    return model


def get_callbacks(patience: int = 10) -> list:
    """
    Standard training callbacks:
      - EarlyStopping on val_loss
      - ReduceLROnPlateau
      - ModelCheckpoint (saves the best epoch)
    """
    os.makedirs(ARTIFACTS_DIR, exist_ok=True)
    return [
        keras.callbacks.EarlyStopping(
            monitor="val_loss",
            patience=patience,
            restore_best_weights=True,
            verbose=1,
        ),
        keras.callbacks.ReduceLROnPlateau(
            monitor="val_loss",
            factor=0.5,
            patience=5,
            min_lr=1e-6,
            verbose=1,
        ),
        keras.callbacks.ModelCheckpoint(
            filepath=MODEL_PATH,
            monitor="val_accuracy",
            save_best_only=True,
            verbose=0,
        ),
    ]
