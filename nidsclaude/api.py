"""
FastAPI backend for NIDS Dashboard
===================================
Run with:  uvicorn api:app --reload --port 8000
"""

from __future__ import annotations
import io
import random

# ── Paste your VirusTotal API key here (free at virustotal.com) ──────────────
VT_API_KEY = "5de8da179c240cd87884a352449a49bdf3f772738d3903afd21d2cc4636e392a"
# ─────────────────────────────────────────────────────────────────────────────
import numpy as np
import pandas as pd
import joblib
from fastapi import FastAPI, UploadFile, File, Form, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import Response
from pydantic import BaseModel
from typing import Optional
from tensorflow import keras

from malware_analysis import (
    compute_hashes,
    extract_strings,
    vt_full_report,
    compute_risk_score,
    generate_pdf_report,
)

# ─────────────────────────────────────────────
# App setup
# ─────────────────────────────────────────────
app = FastAPI(title="NIDS API", version="1.0.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

# ─────────────────────────────────────────────
# Load model & artifacts once at startup
# ─────────────────────────────────────────────
model       = keras.models.load_model("artifacts/nids_model.keras")
scaler      = joblib.load("artifacts/scaler.pkl")
encoder     = joblib.load("artifacts/encoder.pkl")
proto_enc   = joblib.load("artifacts/proto_enc.pkl")
service_enc = joblib.load("artifacts/service_enc.pkl")
state_enc   = joblib.load("artifacts/state_enc.pkl")

CLASSES    = list(encoder.classes_)
ATTACK_CLS = [c for c in CLASSES if c != "Normal"]

CATEGORICAL_COLS = ["proto", "service", "state"]
NUMERICAL_COLS   = [
    "dur", "spkts", "dpkts", "sbytes", "dbytes",
    "rate", "sttl", "dttl", "sload", "dload",
    "smean", "dmean", "sinpkt", "dinpkt",
    "ct_state_ttl", "ct_srv_src", "ct_srv_dst",
]
FEATURE_COLS = CATEGORICAL_COLS + NUMERICAL_COLS

DEMO_TEMPLATES = {
    "Normal":         [113, 0, 2,  0.039, 12, 10, 1470, 1112,  1382,  31,  29,  431327, 336120, 73,  89,  1.43,  0.91, 0,  4,  4],
    "Generic":        [119, 2, 3,  0.000,  2,  0,  114,    0, 125000, 254,   0, 57000000,    0,  57,   0,  0.008, 0.0,  2, 26, 26],
    "Exploits":       [113, 0, 2,  0.487, 10,  8,  828,  354,    58, 254, 252,  29487,  3664, 100,  45, 34.1,  32.2,  1,  1,  1],
    "Reconnaissance": [113, 0, 5,  0.187, 10,  0,  564,    0,    79, 254,   0,  33017,     0,  84,   0, 19.2,   0.0,  2,  1,  1],
}

SCENARIO_DESC = {
    "Normal":         "Regular web browsing — bidirectional, low rate, normal TTL (31/29)",
    "Generic":        "Generic flood attack — one-directional, very high rate, TTL=254",
    "Exploits":       "Exploit attempt — bidirectional, medium rate, attack TTL (254/252)",
    "Reconnaissance": "Port scan / recon — one-directional probing, attack TTL (254/0)",
}

# ─────────────────────────────────────────────
# Helpers
# ─────────────────────────────────────────────

def _predict_flow(features: list[float]):
    arr   = np.array(features, dtype=np.float64).reshape(1, -1)
    arr   = np.nan_to_num(arr, nan=0.0, posinf=0.0, neginf=0.0)
    X     = scaler.transform(arr).astype(np.float32)
    probs = model.predict(X, verbose=0)[0]
    idx   = int(np.argmax(probs))
    return encoder.classes_[idx], float(probs[idx]), {cls: float(p) for cls, p in zip(encoder.classes_, probs)}


def _encode_categoricals(proto_str: str, service_str: str, state_str: str):
    def _safe(enc, val):
        val = str(val).strip().lower()
        known = list(enc.classes_)
        return known.index(val) if val in known else 0
    return _safe(proto_enc, proto_str), _safe(service_enc, service_str), _safe(state_enc, state_str)


# ─────────────────────────────────────────────
# Routes
# ─────────────────────────────────────────────

@app.get("/api/options")
def get_options():
    """Return available classes, encoder options, demo templates, feature metadata."""
    return {
        "classes": CLASSES,
        "attack_classes": ATTACK_CLS,
        "proto_options": list(proto_enc.classes_),
        "service_options": list(service_enc.classes_),
        "state_options": list(state_enc.classes_),
        "feature_cols": FEATURE_COLS,
        "numerical_cols": NUMERICAL_COLS,
        "demo_templates": DEMO_TEMPLATES,
        "scenario_desc": SCENARIO_DESC,
        "num_meta": [
            {"label": "Duration (seconds)",          "step": 0.001, "help": "Normal: ~0.039 | Generic: ~0.000 | Exploits: ~0.487 | Recon: ~0.187"},
            {"label": "Source Packets (spkts)",       "step": 1,     "help": "Normal: 12 | Generic: 2 | Exploits: 10 | Recon: 10"},
            {"label": "Dest Packets (dpkts)",         "step": 1,     "help": "Normal: 10 | Generic: 0 | Exploits: 8 | Recon: 0"},
            {"label": "Source Bytes (sbytes)",        "step": 1,     "help": "Normal: 1470 | Generic: 114 | Exploits: 828 | Recon: 564"},
            {"label": "Dest Bytes (dbytes)",          "step": 1,     "help": "Normal: 1112 | Generic: 0 | Exploits: 354 | Recon: 0"},
            {"label": "Rate (packets/s)",             "step": 1.0,   "help": "Normal: 1382 | Generic: 125000 | Exploits: 58 | Recon: 79"},
            {"label": "Source TTL (sttl)",            "step": 1,     "help": "Normal: 31 | Generic: 254 | Exploits: 254 | Recon: 254 ← KEY"},
            {"label": "Dest TTL (dttl)",              "step": 1,     "help": "Normal: 29 | Generic: 0 | Exploits: 252 | Recon: 0 ← KEY"},
            {"label": "Source Load (sload bps)",      "step": 1.0,   "help": "Normal: 431327 | Generic: 57000000 | Exploits: 29487 | Recon: 33017"},
            {"label": "Dest Load (dload bps)",        "step": 1.0,   "help": "Normal: 336120 | Generic: 0 | Exploits: 3664 | Recon: 0"},
            {"label": "Src Mean Pkt Size (smean)",    "step": 1,     "help": "Normal: 73 | Generic: 57 | Exploits: 100 | Recon: 84"},
            {"label": "Dst Mean Pkt Size (dmean)",    "step": 1,     "help": "Normal: 89 | Generic: 0 | Exploits: 45 | Recon: 0"},
            {"label": "Src Inter-Pkt Time (sinpkt)",  "step": 0.01,  "help": "Normal: 1.43 | Generic: 0.008 | Exploits: 34.1 | Recon: 19.2"},
            {"label": "Dst Inter-Pkt Time (dinpkt)",  "step": 0.01,  "help": "Normal: 0.91 | Generic: 0.0 | Exploits: 32.2 | Recon: 0.0"},
            {"label": "CT State TTL",                 "step": 1,     "help": "Normal: 0 | Generic: 2 | Exploits: 1 | Recon: 2"},
            {"label": "CT Srv Src",                   "step": 1,     "help": "Normal: 4 | Generic: 26 | Exploits: 1 | Recon: 1"},
            {"label": "CT Srv Dst",                   "step": 1,     "help": "Normal: 4 | Generic: 26 | Exploits: 1 | Recon: 1"},
        ],
    }


class PredictRequest(BaseModel):
    features: list[float]


@app.post("/api/predict")
def predict(req: PredictRequest):
    """Predict from raw 20-feature vector."""
    if len(req.features) != 20:
        raise HTTPException(400, f"Expected 20 features, got {len(req.features)}")
    label, conf, probs = _predict_flow(req.features)
    return {"predicted_class": label, "confidence": conf, "probabilities": probs}


class ManualRequest(BaseModel):
    proto: str
    service: str
    state: str
    numerical: list[float]  # 17 values


@app.post("/api/predict/manual")
def predict_manual(req: ManualRequest):
    """Predict from categorical + numerical inputs."""
    if len(req.numerical) != 17:
        raise HTTPException(400, "Expected 17 numerical features")
    p_idx, s_idx, st_idx = _encode_categoricals(req.proto, req.service, req.state)
    features = [float(p_idx), float(s_idx), float(st_idx)] + req.numerical
    label, conf, probs = _predict_flow(features)
    return {"predicted_class": label, "confidence": conf, "probabilities": probs,
            "features": features}


class DemoRequest(BaseModel):
    attack_prob: float = 0.4


@app.post("/api/demo")
def demo_flow(req: DemoRequest):
    """Generate and predict a synthetic demo flow."""
    if random.random() < req.attack_prob:
        true_cls = random.choice(ATTACK_CLS)
    else:
        true_cls = "Normal"
    base     = DEMO_TEMPLATES[true_cls]
    features = [v * random.uniform(0.88, 1.12) for v in base]
    label, conf, probs = _predict_flow(features)
    return {
        "true_class":      true_cls,
        "predicted_class": label,
        "confidence":      conf,
        "probabilities":   probs,
        "features":        features,
    }


@app.post("/api/batch")
async def batch_predict(file: UploadFile = File(...)):
    """Run batch inference on an uploaded CSV."""
    content = await file.read()
    try:
        df = pd.read_csv(io.BytesIO(content), low_memory=False)
    except Exception as e:
        raise HTTPException(400, f"Could not parse CSV: {e}")

    df.columns = df.columns.str.strip()

    # Encode string categoricals if present
    for col, enc in [("proto", proto_enc), ("service", service_enc), ("state", state_enc)]:
        if col in df.columns and df[col].dtype == object:
            known = set(enc.classes_)
            df[col] = enc.transform(
                df[col].astype(str).str.strip().str.lower()
                       .apply(lambda x: x if x in known else enc.classes_[0])
            )

    missing = [c for c in FEATURE_COLS if c not in df.columns]
    if missing:
        raise HTTPException(400, f"Missing columns: {missing}")

    raw = df[FEATURE_COLS].values.astype(np.float64)
    raw = np.nan_to_num(raw, nan=0.0, posinf=0.0, neginf=0.0)
    X   = scaler.transform(raw).astype(np.float32)
    probs_all  = model.predict(X, batch_size=2048, verbose=0)
    pred_idx   = np.argmax(probs_all, axis=1)
    df["predicted_class"] = encoder.classes_[pred_idx]
    df["confidence"]      = probs_all[np.arange(len(probs_all)), pred_idx].round(4)

    counts  = df["predicted_class"].value_counts().to_dict()
    total   = len(df)
    attacks = int(df[df["predicted_class"] != "Normal"].shape[0])

    sample = df[FEATURE_COLS + ["predicted_class", "confidence"]].head(100)
    sample_records = sample.to_dict(orient="records")

    csv_out = df.to_csv(index=False)

    return {
        "total":    total,
        "attacks":  attacks,
        "counts":   counts,
        "sample":   sample_records,
        "csv":      csv_out,
    }


@app.post("/api/malware/analyze")
async def malware_analyze(
    file: UploadFile = File(...),
    vt_key: Optional[str] = Form(default=""),
):
    """Hash, string-extract, VirusTotal scan, risk score a file."""
    file_bytes = await file.read()
    filename   = file.filename or "unknown"

    hashes  = compute_hashes(file_bytes)
    strings = extract_strings(file_bytes)

    resolved_key = (vt_key or "").strip() or VT_API_KEY.strip()
    vt_report = None
    if resolved_key:
        vt_report = vt_full_report(file_bytes, filename, hashes["SHA256"], resolved_key)

    risk = compute_risk_score(hashes, strings, vt_report)

    return {
        "filename":  filename,
        "hashes":    hashes,
        "strings": {
            "total":     len(strings["all"]),
            "urls":      strings["urls"],
            "ips":       strings["ips"],
            "registry":  strings["registry"],
            "functions": strings["functions"],
            "sample":    strings["all"][:200],
        },
        "vt_report": vt_report,
        "risk":      risk,
    }


@app.post("/api/malware/pdf")
async def malware_pdf(
    file: UploadFile = File(...),
    vt_key: Optional[str] = Form(default=""),
):
    """Return a PDF malware analysis report."""
    file_bytes = await file.read()
    filename   = file.filename or "unknown"

    hashes    = compute_hashes(file_bytes)
    strings   = extract_strings(file_bytes)
    resolved_key = (vt_key or "").strip() or VT_API_KEY.strip()
    vt_report = None
    if resolved_key:
        vt_report = vt_full_report(file_bytes, filename, hashes["SHA256"], resolved_key)
    risk      = compute_risk_score(hashes, strings, vt_report)
    pdf_bytes = generate_pdf_report(filename, hashes, strings, vt_report, risk)

    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="malware_report_{filename}.pdf"'},
    )
