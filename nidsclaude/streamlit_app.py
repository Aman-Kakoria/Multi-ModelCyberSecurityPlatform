"""
NIDS Streamlit Dashboard — UNSW-NB15 Dataset
=============================================
Run with:  streamlit run streamlit_app.py
"""

import time
import random
import numpy as np
import pandas as pd
import joblib
import streamlit as st
import matplotlib.pyplot as plt
import matplotlib
matplotlib.use("Agg")
from tensorflow import keras
from collections import deque

from malware_analysis import (
    compute_hashes,
    extract_strings,
    vt_full_report,
    compute_risk_score,
    generate_pdf_report,
)

# ─────────────────────────────────────────────
# Page config
# ─────────────────────────────────────────────
st.set_page_config(
    page_title="NIDS Dashboard",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# ─────────────────────────────────────────────
# Load model & artifacts (cached)
# ─────────────────────────────────────────────
@st.cache_resource
def load_artifacts():
    model       = keras.models.load_model("artifacts/nids_model.keras")
    scaler      = joblib.load("artifacts/scaler.pkl")
    encoder     = joblib.load("artifacts/encoder.pkl")
    proto_enc   = joblib.load("artifacts/proto_enc.pkl")
    service_enc = joblib.load("artifacts/service_enc.pkl")
    state_enc   = joblib.load("artifacts/state_enc.pkl")
    return model, scaler, encoder, proto_enc, service_enc, state_enc

model, scaler, encoder, proto_enc, service_enc, state_enc = load_artifacts()

CLASSES    = list(encoder.classes_)
ATTACK_CLS = [c for c in CLASSES if c != "Normal"]

# ── Categorical options (from encoders) ───────────────────────────────────
PROTO_OPTIONS   = list(proto_enc.classes_)
SERVICE_OPTIONS = list(service_enc.classes_)
STATE_OPTIONS   = list(state_enc.classes_)

# ── Feature column order (must match data_preprocessing.py) ──────────────
CATEGORICAL_COLS = ["proto", "service", "state"]
NUMERICAL_COLS   = [
    "dur", "spkts", "dpkts", "sbytes", "dbytes",
    "rate", "sttl", "dttl", "sload", "dload",
    "smean", "dmean", "sinpkt", "dinpkt",
    "ct_state_ttl", "ct_srv_src", "ct_srv_dst",
]
FEATURE_COLS = CATEGORICAL_COLS + NUMERICAL_COLS   # 20 features

CLASS_COLORS = {
    "Normal":         "#2ecc71",
    "Generic":        "#e74c3c",
    "Exploits":       "#e67e22",
    "Reconnaissance": "#f1c40f",
}

# ─────────────────────────────────────────────
# Demo templates  (proto/service/state as encoded integers — from real data medians)
# ─────────────────────────────────────────────
# [proto_idx, service_idx, state_idx,
#  dur, spkts, dpkts, sbytes, dbytes, rate,
#  sttl, dttl, sload, dload, smean, dmean,
#  sinpkt, dinpkt, ct_state_ttl, ct_srv_src, ct_srv_dst]
# proto: 113=tcp, 119=udp  |  service: 0='-', 2='dns'  |  state: 2='fin', 3='int', 5='req'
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


def encode_categoricals(proto_str: str, service_str: str, state_str: str):
    def _safe(enc, val):
        val = str(val).strip().lower()
        known = list(enc.classes_)
        return known.index(val) if val in known else 0
    return (
        _safe(proto_enc,   proto_str),
        _safe(service_enc, service_str),
        _safe(state_enc,   state_str),
    )


def predict_flow(features):
    arr   = np.array(features, dtype=np.float64).reshape(1, -1)
    arr   = np.nan_to_num(arr, nan=0.0, posinf=0.0, neginf=0.0)
    X     = scaler.transform(arr).astype(np.float32)
    probs = model.predict(X, verbose=0)[0]
    idx   = int(np.argmax(probs))
    return encoder.classes_[idx], float(probs[idx]), probs


def generate_demo_flow(attack_prob: float = 0.40):
    if random.random() < attack_prob:
        cls = random.choice(ATTACK_CLS)
    else:
        cls = "Normal"
    base  = DEMO_TEMPLATES[cls]
    noise = [v * random.uniform(0.88, 1.12) for v in base]
    return noise, cls


# ─────────────────────────────────────────────
# Session state
# ─────────────────────────────────────────────
def init_state():
    defaults = dict(
        history=[], running=False, total=0, attacks=0,
        class_counts={c: 0 for c in CLASSES},
        recent=deque(maxlen=50),
        conf_history=deque(maxlen=100),
        last_alert=None,
    )
    for k, v in defaults.items():
        if k not in st.session_state:
            st.session_state[k] = v

init_state()

# ─────────────────────────────────────────────
# Sidebar
# ─────────────────────────────────────────────
with st.sidebar:
    st.image("https://img.icons8.com/color/96/firewall.png", width=80)
    st.title("NIDS Control Panel")
    st.markdown("---")

    mode = st.radio("Mode", ["🎭 Demo Mode", "📂 Batch Mode", "🔍 Manual Input", "🦠 Malware Analysis"])
    st.markdown("---")

    if mode == "🎭 Demo Mode":
        attack_prob = st.slider("Attack probability", 0.0, 1.0, 0.4, 0.05)
        speed       = st.slider("Flows per second", 1, 20, 5)
        col1, col2  = st.columns(2)
        if col1.button("▶ Start", use_container_width=True):
            st.session_state.running = True
        if col2.button("⏹ Stop", use_container_width=True):
            st.session_state.running = False

    elif mode == "📂 Batch Mode":
        uploaded = st.file_uploader("Upload CSV", type="csv")

    st.markdown("---")
    if st.button("🗑 Reset Stats", use_container_width=True):
        for k in ["history","total","attacks","class_counts","recent","conf_history","last_alert"]:
            st.session_state[k] = (
                [] if k == "history" else
                0  if k in ("total","attacks") else
                {c: 0 for c in CLASSES} if k == "class_counts" else
                deque(maxlen=50)  if k == "recent" else
                deque(maxlen=100) if k == "conf_history" else
                None
            )
        st.rerun()

    st.markdown("---")
    st.caption("**Dataset:** UNSW-NB15")
    st.caption("**Classes:** Normal | Generic | Exploits | Reconnaissance")
    st.caption("**Accuracy:** 93.40%")
    st.caption("**Features:** 20 (3 categorical + 17 numerical)")

# ─────────────────────────────────────────────
# Header
# ─────────────────────────────────────────────
st.markdown("""
<h1 style='text-align:center; color:#2c3e50;'>
    🛡️ Network Intrusion Detection System
</h1>
<p style='text-align:center; color:#7f8c8d;'>
    Keras Deep Learning Model &bull; UNSW-NB15 Dataset &bull; 4 Traffic Classes
</p>
<hr>
""", unsafe_allow_html=True)

alert_box = st.empty()

# ─────────────────────────────────────────────
# KPI row
# ─────────────────────────────────────────────
k1, k2, k3, k4, k5 = st.columns(5)
kpi_total   = k1.empty()
kpi_attacks = k2.empty()
kpi_benign  = k3.empty()
kpi_rate    = k4.empty()
kpi_acc     = k5.empty()

def render_kpis():
    s    = st.session_state
    rate = f"{s['attacks']/s['total']*100:.1f}%" if s['total'] else "0%"
    kpi_total.metric("Total Flows",  f"{s['total']:,}")
    kpi_attacks.metric("Attacks",    f"{s['attacks']:,}")
    kpi_benign.metric("Normal",      f"{s['total']-s['attacks']:,}")
    kpi_rate.metric("Attack Rate",   rate)
    kpi_acc.metric("Model Accuracy", "93.40%")

render_kpis()
st.markdown("---")

# ─────────────────────────────────────────────
# Chart row
# ─────────────────────────────────────────────
col_bar, col_pie, col_conf = st.columns([2, 2, 3])

with col_bar:
    st.subheader("Detections by Class")
    bar_chart = st.empty()
with col_pie:
    st.subheader("Traffic Mix")
    pie_chart = st.empty()
with col_conf:
    st.subheader("Confidence Over Time")
    conf_chart = st.empty()


def render_charts():
    s  = st.session_state
    cc = s["class_counts"]

    fig1, ax1 = plt.subplots(figsize=(4, 3))
    labels = list(cc.keys()); values = list(cc.values())
    colors = [CLASS_COLORS.get(l, "#95a5a6") for l in labels]
    ax1.bar(labels, values, color=colors)
    ax1.set_ylabel("Count")
    ax1.tick_params(axis='x', rotation=20, labelsize=7)
    plt.tight_layout(); bar_chart.pyplot(fig1, clear_figure=True); plt.close(fig1)

    fig2, ax2 = plt.subplots(figsize=(4, 3))
    non_zero = [(l, v) for l, v in cc.items() if v > 0]
    if non_zero:
        lbls, vals = zip(*non_zero)
        clrs = [CLASS_COLORS.get(l, "#95a5a6") for l in lbls]
        ax2.pie(vals, labels=lbls, colors=clrs, autopct="%1.0f%%", textprops={"fontsize": 7})
    else:
        ax2.text(0.5, 0.5, "No data yet", ha="center", va="center"); ax2.axis("off")
    plt.tight_layout(); pie_chart.pyplot(fig2, clear_figure=True); plt.close(fig2)

    fig3, ax3 = plt.subplots(figsize=(6, 3))
    if s["conf_history"]:
        ax3.plot(list(s["conf_history"]), color="#3498db", linewidth=1)
        ax3.axhline(y=0.9, color="orange", linestyle="--", linewidth=0.8, label="90% threshold")
        ax3.set_ylim(0, 1.05); ax3.set_ylabel("Confidence"); ax3.set_xlabel("Flow #")
        ax3.legend(fontsize=7)
    else:
        ax3.text(0.5, 0.5, "No data yet", ha="center", va="center"); ax3.axis("off")
    plt.tight_layout(); conf_chart.pyplot(fig3, clear_figure=True); plt.close(fig3)

render_charts()
st.markdown("---")

# ─────────────────────────────────────────────
# Live feed table
# ─────────────────────────────────────────────
st.subheader("Live Detection Feed (last 20 flows)")
table_placeholder = st.empty()

def render_table():
    rows = list(st.session_state["recent"])[-20:]
    if rows:
        df = pd.DataFrame(rows, columns=["#", "Predicted Class", "Confidence", "Status"])
        df = df.iloc[::-1].reset_index(drop=True)
        table_placeholder.dataframe(df, use_container_width=True, hide_index=True)
    else:
        table_placeholder.info("No flows processed yet.")

render_table()

# ─────────────────────────────────────────────
# Manual Input Mode
# ─────────────────────────────────────────────
if mode == "🔍 Manual Input":
    st.markdown("---")
    st.subheader("Manual Flow Prediction")

    # ── Reference table ───────────────────────────────────────────────────
    with st.expander("📋 What values should I enter? (Reference Guide)", expanded=True):
        st.markdown("""
| Feature | ✅ Normal | 🔴 Generic (Flood) | 🟠 Exploits | 🟡 Reconnaissance |
|---|---|---|---|---|
| **Protocol** | tcp | tcp | tcp | tcp |
| **Service** | http | - (none) | - (none) | - (none) |
| **State** | FIN | INT | FIN | REQ |
| **Duration (s)** | 0.039 | ~0.000 | ~0.487 | ~0.187 |
| **Src Packets** | 12 | 2 | 10 | 10 |
| **Dst Packets** | 10 | 0 | 8 | 0 |
| **Src Bytes** | 1470 | 114 | 828 | 564 |
| **Dst Bytes** | 1112 | 0 | 354 | 0 |
| **Rate (pkt/s)** | 1382 | **125,000** | 58 | 79 |
| **Src TTL** | **31** | **254** | **254** | **254** |
| **Dst TTL** | **29** | **0** | **252** | **0** |

> **Key rule:** Normal traffic has low TTL (~31) and gets responses (Dst Packets > 0).
> Attacks have high TTL (254) and often get no response (Dst Packets = 0).
""")

    # ── Quick-load scenario buttons ───────────────────────────────────────
    st.markdown("**Load a scenario instantly:**")
    tcols = st.columns(4)
    ICONS = {"Normal": "✅", "Generic": "🔴", "Exploits": "🟠", "Reconnaissance": "🟡"}
    for i, (cls, feats) in enumerate(DEMO_TEMPLATES.items()):
        if tcols[i].button(f"{ICONS[cls]} {cls}", use_container_width=True, key=f"tpl_{i}"):
            st.session_state["_loaded_cls"]    = cls
            st.session_state["_loaded_feats"]  = feats
            st.session_state["mi_proto"]   = proto_enc.classes_[int(feats[0])]
            st.session_state["mi_service"] = service_enc.classes_[int(feats[1])]
            st.session_state["mi_state"]   = state_enc.classes_[int(feats[2])]
            for j, v in enumerate(feats[3:], start=0):
                st.session_state[f"mi_num_{j}"] = float(v)
            st.rerun()

    if "_loaded_cls" in st.session_state:
        cls  = st.session_state["_loaded_cls"]
        icon = ICONS[cls]
        desc = SCENARIO_DESC[cls]
        clr  = "green" if cls == "Normal" else "red"
        st.markdown(
            f"<div style='background:#f0f0f0;padding:8px;border-radius:6px;'>"
            f"<b style='color:{clr};'>{icon} Loaded: {cls}</b> — {desc}"
            f"</div>", unsafe_allow_html=True
        )

    st.markdown("---")
    st.markdown("**Or adjust values manually:**")

    # ── Categorical inputs (dropdowns) ────────────────────────────────────
    cat_c1, cat_c2, cat_c3 = st.columns(3)

    proto_val = cat_c1.selectbox(
        "Protocol (proto)",
        options=PROTO_OPTIONS,
        index=PROTO_OPTIONS.index(st.session_state.get("mi_proto", "tcp"))
              if st.session_state.get("mi_proto", "tcp") in PROTO_OPTIONS else 0,
        help="Network protocol. tcp = most common. icmp = ping/flood attacks.",
        key="mi_proto",
    )
    service_val = cat_c2.selectbox(
        "Service",
        options=SERVICE_OPTIONS,
        index=SERVICE_OPTIONS.index(st.session_state.get("mi_service", "-"))
              if st.session_state.get("mi_service", "-") in SERVICE_OPTIONS else 0,
        help="Target service. 'http' = normal web traffic. '-' = unknown/attack traffic.",
        key="mi_service",
    )
    state_val = cat_c3.selectbox(
        "Connection State",
        options=STATE_OPTIONS,
        index=STATE_OPTIONS.index(st.session_state.get("mi_state", "fin"))
              if st.session_state.get("mi_state", "fin") in STATE_OPTIONS else 0,
        help="fin = normal complete connection. int = interrupted. req = request only (recon).",
        key="mi_state",
    )

    # ── Numerical inputs — all typeable number fields ─────────────────────
    NUM_META = [
        ("Duration (seconds)",          0.001,  "Normal: ~0.039    | Generic: ~0.000   | Exploits: ~0.487  | Recon: ~0.187"),
        ("Source Packets (spkts)",      1,      "Normal: 12        | Generic: 2         | Exploits: 10      | Recon: 10"),
        ("Dest Packets (dpkts)",        1,      "Normal: 10        | Generic: 0         | Exploits: 8       | Recon: 0"),
        ("Source Bytes (sbytes)",       1,      "Normal: 1470      | Generic: 114       | Exploits: 828     | Recon: 564"),
        ("Dest Bytes (dbytes)",         1,      "Normal: 1112      | Generic: 0         | Exploits: 354     | Recon: 0"),
        ("Rate (packets/s)",            1.0,    "Normal: 1382      | Generic: 125000    | Exploits: 58      | Recon: 79"),
        ("Source TTL (sttl)",           1,      "Normal: 31        | Generic: 254       | Exploits: 254     | Recon: 254  ← KEY"),
        ("Dest TTL (dttl)",             1,      "Normal: 29        | Generic: 0         | Exploits: 252     | Recon: 0    ← KEY"),
        ("Source Load (sload bps)",     1.0,    "Normal: 431327    | Generic: 57000000  | Exploits: 29487   | Recon: 33017"),
        ("Dest Load (dload bps)",       1.0,    "Normal: 336120    | Generic: 0         | Exploits: 3664    | Recon: 0"),
        ("Src Mean Pkt Size (smean)",   1,      "Normal: 73        | Generic: 57        | Exploits: 100     | Recon: 84"),
        ("Dst Mean Pkt Size (dmean)",   1,      "Normal: 89        | Generic: 0         | Exploits: 45      | Recon: 0"),
        ("Src Inter-Pkt Time (sinpkt)", 0.01,   "Normal: 1.43      | Generic: 0.008     | Exploits: 34.1    | Recon: 19.2"),
        ("Dst Inter-Pkt Time (dinpkt)", 0.01,   "Normal: 0.91      | Generic: 0.0       | Exploits: 32.2    | Recon: 0.0"),
        ("CT State TTL",                1,      "Normal: 0         | Generic: 2         | Exploits: 1       | Recon: 2"),
        ("CT Srv Src",                  1,      "Normal: 4         | Generic: 26        | Exploits: 1       | Recon: 1"),
        ("CT Srv Dst",                  1,      "Normal: 4         | Generic: 26        | Exploits: 1       | Recon: 1"),
    ]

    normal_num = DEMO_TEMPLATES["Normal"][3:]

    st.markdown("**Type your values below** *(hover the ? for guidance on each field)*")
    num_vals = []
    row_cols = [st.columns(3) for _ in range(6)]   # 6 rows × 3 cols = 18 slots (last row has 2)
    flat_cols = [c for row in row_cols for c in row]

    for j, ((label, step, help_txt), col) in enumerate(zip(NUM_META, flat_cols)):
        default = float(st.session_state.get(f"mi_num_{j}", normal_num[j]))
        v = col.number_input(
            label,
            value=default,
            step=float(step),
            help=help_txt,
            key=f"mi_num_{j}",
            format="%.4f",
        )
        num_vals.append(float(v))

    # Build final 20-feature vector
    p_idx, s_idx, st_idx = encode_categoricals(proto_val, service_val, state_val)
    final_features = [float(p_idx), float(s_idx), float(st_idx)] + num_vals

    with st.expander("🔢 Full 20-feature vector being sent to model"):
        fd = pd.DataFrame({"Feature": FEATURE_COLS, "Value": final_features})
        st.dataframe(fd, use_container_width=True, hide_index=True)

    # ── Predict ───────────────────────────────────────────────────────────
    st.markdown("")
    if st.button("🔎 Predict Now", type="primary", use_container_width=False):
        label, conf, probs = predict_flow(final_features)

        if label == "Normal":
            st.success(f"✅ **NORMAL TRAFFIC** — Confidence: {conf*100:.2f}%")
        else:
            st.error(f"🚨 **ATTACK DETECTED: {label}** — Confidence: {conf*100:.2f}%")

        prob_df = pd.DataFrame({
            "Class": CLASSES,
            "Probability": [float(p) for p in probs],
        }).sort_values("Probability", ascending=True)

        fig, ax = plt.subplots(figsize=(6, 3))
        bar_colors = [CLASS_COLORS.get(c, "#95a5a6") for c in prob_df["Class"]]
        bars = ax.barh(prob_df["Class"], prob_df["Probability"] * 100, color=bar_colors)
        ax.bar_label(bars, fmt="%.1f%%", padding=3, fontsize=9)
        ax.set_xlabel("Probability (%)")
        ax.set_xlim(0, 115)
        ax.set_title("Class Probabilities")
        plt.tight_layout()
        st.pyplot(fig, clear_figure=True)
        plt.close(fig)

# ─────────────────────────────────────────────
# Batch Mode
# ─────────────────────────────────────────────
if mode == "📂 Batch Mode":
    st.markdown("---")
    st.subheader("Batch File Prediction")

    st.info(
        "Upload a CSV that contains these columns: "
        + " | ".join(FEATURE_COLS)
        + "\n\nOr upload the **UNSW_NB15_testing-set.csv** directly."
    )

    if "uploaded" not in dir():
        uploaded = None

    if uploaded is not None:
        df_raw = pd.read_csv(uploaded, low_memory=False)
        df_raw.columns = df_raw.columns.str.strip()

        # Encode categoricals if present as strings
        if "proto" in df_raw.columns and df_raw["proto"].dtype == object:
            def _safe_transform(enc, series):
                known = set(enc.classes_)
                return enc.transform(series.apply(lambda x: x if x in known else enc.classes_[0]))
            df_raw["proto"]   = _safe_transform(proto_enc,   df_raw["proto"].astype(str).str.strip().str.lower())
            df_raw["service"] = _safe_transform(service_enc, df_raw["service"].astype(str).str.strip().str.lower())
            df_raw["state"]   = _safe_transform(state_enc,   df_raw["state"].astype(str).str.strip().str.lower())

        missing = [c for c in FEATURE_COLS if c not in df_raw.columns]
        if missing:
            st.error(f"Missing columns: {missing}")
        else:
            with st.spinner("Running batch inference…"):
                raw = df_raw[FEATURE_COLS].values.astype(np.float64)
                raw = np.nan_to_num(raw, nan=0.0, posinf=0.0, neginf=0.0)
                X   = scaler.transform(raw).astype(np.float32)
                probs_all = model.predict(X, batch_size=2048, verbose=0)
                pred_idx  = np.argmax(probs_all, axis=1)
                df_raw["predicted_class"] = encoder.classes_[pred_idx]
                df_raw["confidence"]      = probs_all[np.arange(len(probs_all)), pred_idx].round(4)

            counts  = df_raw["predicted_class"].value_counts()
            total   = len(df_raw)
            attacks = df_raw[df_raw["predicted_class"] != "Normal"].shape[0]

            b1, b2, b3 = st.columns(3)
            b1.metric("Total Flows",   f"{total:,}")
            b2.metric("Attacks Found", f"{attacks:,}")
            b3.metric("Attack Rate",   f"{attacks/total*100:.1f}%")

            fig, axes = plt.subplots(1, 2, figsize=(10, 4))
            colors = [CLASS_COLORS.get(c, "#95a5a6") for c in counts.index]
            axes[0].bar(counts.index, counts.values, color=colors)
            axes[0].set_title("Prediction Distribution")
            axes[0].tick_params(axis='x', rotation=20, labelsize=8)

            non_zero = counts[counts > 0]
            clrs2 = [CLASS_COLORS.get(c, "#95a5a6") for c in non_zero.index]
            axes[1].pie(non_zero.values, labels=non_zero.index, colors=clrs2,
                        autopct="%1.1f%%", textprops={"fontsize": 8})
            axes[1].set_title("Traffic Mix")
            plt.tight_layout()
            st.pyplot(fig, clear_figure=True)
            plt.close(fig)

            st.subheader("Sample Predictions (first 100 rows)")
            st.dataframe(
                df_raw[FEATURE_COLS + ["predicted_class", "confidence"]].head(100),
                use_container_width=True,
            )

            csv_out = df_raw.to_csv(index=False).encode("utf-8")
            st.download_button("⬇ Download Full Results CSV", csv_out,
                               file_name="nids_results.csv", mime="text/csv")
    else:
        st.caption("Required columns: " + " | ".join(FEATURE_COLS))

# ─────────────────────────────────────────────
# Demo Mode live loop
# ─────────────────────────────────────────────
if mode == "🎭 Demo Mode" and st.session_state.running:
    delay = 1.0 / speed
    features, true_cls = generate_demo_flow(attack_prob)
    label, conf, probs = predict_flow(features)

    s = st.session_state
    s["total"] += 1
    s["class_counts"][label] += 1
    if label != "Normal":
        s["attacks"] += 1
        s["last_alert"] = label
    s["conf_history"].append(conf)
    s["recent"].append([s["total"], label, f"{conf*100:.1f}%",
                        "🚨 ATTACK" if label != "Normal" else "✅ OK"])

    if label != "Normal":
        alert_box.error(f"🚨 ATTACK DETECTED: **{label}** — Confidence: {conf*100:.2f}%")
    else:
        alert_box.success(f"✅ Flow #{s['total']} — **Normal** traffic ({conf*100:.2f}%)")

    render_kpis(); render_charts(); render_table()
    time.sleep(delay)
    st.rerun()

elif mode == "🎭 Demo Mode" and not st.session_state.running:
    if st.session_state["total"] == 0:
        alert_box.info("👈 Press **▶ Start** in the sidebar to begin live detection.")

# ─────────────────────────────────────────────
# Malware Analysis Mode
# ─────────────────────────────────────────────
if mode == "🦠 Malware Analysis":
    st.markdown("---")
    st.subheader("🦠 Malware Analysis Framework")
    st.caption(
        "Upload any file to calculate hashes, extract strings, "
        "scan via VirusTotal, and download a detailed PDF report."
    )

    mal_file = st.file_uploader("Upload a file for analysis", type=None,
                                help="Supports any file type: exe, dll, pdf, docx, zip, etc.")

    with st.expander("🔑 VirusTotal API Key (optional — free at virustotal.com)"):
        vt_key = st.text_input("API Key", type="password",
                               placeholder="Paste your free VirusTotal API key here")

    if mal_file is not None:
        file_bytes = mal_file.read()
        filename   = mal_file.name

        if st.button("🔬 Analyse File", use_container_width=False, type="primary"):
            with st.spinner("Computing hashes…"):
                hashes = compute_hashes(file_bytes)
            with st.spinner("Extracting strings…"):
                strings = extract_strings(file_bytes)

            vt_report = None
            if vt_key.strip():
                with st.spinner("Querying VirusTotal…"):
                    vt_report = vt_full_report(file_bytes, filename, hashes["SHA256"], vt_key.strip())
            else:
                st.info("No API key — VirusTotal section skipped.")

            risk = compute_risk_score(hashes, strings, vt_report)

            verdict_colors = {
                "HIGH RISK":       ("error",   "🔴"),
                "MEDIUM RISK":     ("warning", "🟠"),
                "LOW RISK":        ("warning", "🟡"),
                "CLEAN / UNKNOWN": ("success", "🟢"),
            }
            fn_name, icon = verdict_colors.get(risk["verdict"], ("info", "⚪"))
            getattr(st, fn_name)(f"{icon} **{risk['verdict']}** — Risk Score: {risk['score']}/100")
            for r in risk.get("reasons", []):
                st.caption(f"• {r}")

            st.markdown("---")
            st.markdown("#### 🔐 Cryptographic Hashes")
            hc1, hc2, hc3 = st.columns(3)
            hc1.code(f"MD5\n{hashes['MD5']}")
            hc2.code(f"SHA1\n{hashes['SHA1']}")
            hc3.code(f"SHA256\n{hashes['SHA256']}")
            st.caption(f"File size: {hashes['Size']:,} bytes ({hashes['Size']/1024:.1f} KB)")

            st.markdown("---")
            st.markdown("#### 🌐 VirusTotal Results")
            if vt_report and "stats" in vt_report:
                stats      = vt_report["stats"]
                malicious  = stats.get("malicious", 0)
                suspicious = stats.get("suspicious", 0)
                total_av   = sum(stats.values()) or 1

                vc1, vc2, vc3, vc4 = st.columns(4)
                vc1.metric("Malicious",     malicious)
                vc2.metric("Suspicious",    suspicious)
                vc3.metric("Undetected",    stats.get("undetected", 0))
                vc4.metric("Total Engines", total_av)

                flagged = [
                    {"Engine": eng, "Detection": info.get("result", "—")}
                    for eng, info in (vt_report.get("results") or {}).items()
                    if info.get("category") in ("malicious", "suspicious")
                ]
                if flagged:
                    st.markdown(f"**{len(flagged)} engine(s) flagged this file:**")
                    st.dataframe(pd.DataFrame(flagged), use_container_width=True, hide_index=True)
            elif vt_report and "error" in vt_report:
                st.error(f"VirusTotal error: {vt_report['error']}")
            else:
                st.info("VirusTotal scan skipped (no API key).")

            st.markdown("---")
            st.markdown("#### 🔍 Extracted Strings")
            sc1, sc2, sc3, sc4, sc5 = st.columns(5)
            sc1.metric("Total",      len(strings["all"]))
            sc2.metric("URLs",       len(strings["urls"]))
            sc3.metric("IPs",        len(strings["ips"]))
            sc4.metric("Registry",   len(strings["registry"]))
            sc5.metric("Susp. APIs", len(strings["functions"]))

            tabs = st.tabs(["🌐 URLs", "📡 IPs", "🗝 Registry", "⚙ API Calls", "📄 All Strings"])
            with tabs[0]:
                [st.code(u) for u in strings["urls"]] or st.info("No URLs found.")
            with tabs[1]:
                [st.code(ip) for ip in strings["ips"]] or st.info("No IPs found.")
            with tabs[2]:
                [st.code(r) for r in strings["registry"]] or st.info("No registry paths found.")
            with tabs[3]:
                [st.code(fn) for fn in strings["functions"]] or st.info("No suspicious APIs found.")
            with tabs[4]:
                st.caption(f"Showing first 200 of {len(strings['all'])} strings")
                st.text("\n".join(strings["all"][:200]))

            st.markdown("---")
            st.markdown("#### 📄 Download PDF Report")
            with st.spinner("Generating PDF…"):
                pdf_bytes = generate_pdf_report(filename, hashes, strings, vt_report, risk)
            st.download_button("⬇ Download Full PDF Report", data=pdf_bytes,
                               file_name=f"malware_report_{filename}.pdf",
                               mime="application/pdf")
            st.success("Analysis complete!")
    else:
        st.info("👆 Upload a file above to begin analysis.")
