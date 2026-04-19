"""
Generates a vertical flowchart-style architecture diagram for the
Multi-Model CyberSecurity Platform (4 modules), inspired by the
phishing-detection pipeline style (boxes + arrows + phase brackets).

Modules:
  1. Phishing Website Detection  (blue)
  2. Email Phishing Detection    (green)
  3. NIDS – Network Intrusion    (orange-red)
  4. Malware Analysis            (purple)
"""

import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch

# ── canvas ────────────────────────────────────────────────────────────────────
FIG_W, FIG_H = 18, 24
fig, ax = plt.subplots(figsize=(FIG_W, FIG_H))
ax.set_xlim(0, FIG_W)
ax.set_ylim(0, FIG_H)
ax.axis('off')
BG = '#0d1117'
fig.patch.set_facecolor(BG)
ax.set_facecolor(BG)

# ── palette ───────────────────────────────────────────────────────────────────
C_BLUE   = '#1f6feb'   # Phishing Website
C_GREEN  = '#3fb950'   # Email Phishing
C_ORANGE = '#f78166'   # NIDS
C_PURPLE = '#a371f7'   # Malware Analysis
C_AMBER  = '#d2a679'   # External API / VirusTotal
C_GREY   = '#8b949e'
C_TEXT   = '#e6edf3'
C_DIM    = '#8b949e'

# column x-centres for 4 modules
CX = [3.0, 6.5, 10.0, 13.5]
COLS = [C_BLUE, C_GREEN, C_ORANGE, C_PURPLE]

# ── helpers ───────────────────────────────────────────────────────────────────
def rbox(ax, cx, cy, w, h, color, label, sub='', lsize=8.5, ssize=7):
    x, y = cx - w / 2, cy - h / 2
    patch = FancyBboxPatch(
        (x, y), w, h,
        boxstyle="round,pad=0.05,rounding_size=0.22",
        linewidth=1.8, edgecolor=color,
        facecolor=color + '28', zorder=3)
    ax.add_patch(patch)
    ty = cy + (0.17 if sub else 0)
    ax.text(cx, ty, label, ha='center', va='center',
            fontsize=lsize, fontweight='bold', color=C_TEXT, zorder=4)
    if sub:
        ax.text(cx, cy - 0.21, sub, ha='center', va='center',
                fontsize=ssize, color=C_DIM, zorder=4)

def arr(ax, x1, y1, x2, y2, color=C_GREY, lw=1.4, rad=0.0):
    ax.annotate('', xy=(x2, y2), xytext=(x1, y1),
                arrowprops=dict(arrowstyle='->', color=color, lw=lw,
                                connectionstyle=f'arc3,rad={rad}'),
                zorder=2)

def phase_bracket(ax, label, y_top, y_bot, color, x_right=15.3):
    mid = (y_top + y_bot) / 2
    bx = x_right + 0.12
    ax.plot([bx, bx],       [y_bot, y_top], color=color, lw=2, zorder=3)
    ax.plot([bx, bx + 0.25],[y_top, y_top], color=color, lw=2, zorder=3)
    ax.plot([bx, bx + 0.25],[y_bot, y_bot], color=color, lw=2, zorder=3)
    ax.text(bx + 0.6, mid, label, ha='center', va='center',
            fontsize=8.5, fontweight='bold', color=color, rotation=90, zorder=4)

# ══════════════════════════════════════════════════════════════════════════════
# TITLE
# ══════════════════════════════════════════════════════════════════════════════
ax.text(8.25, 23.5, 'Multi-Model CyberSecurity Platform',
        ha='center', va='center', fontsize=15, fontweight='bold', color=C_TEXT)
ax.text(8.25, 23.05, 'System Architecture & Detection Pipeline',
        ha='center', va='center', fontsize=10, color=C_DIM)

# ══════════════════════════════════════════════════════════════════════════════
# MODULE HEADER LABELS
# ══════════════════════════════════════════════════════════════════════════════
headers = [
    'Phishing Website\nDetection',
    'Email Phishing\nDetection',
    'Network Intrusion\nDetection (NIDS)',
    'Malware\nAnalysis',
]
for cx, col, hdr in zip(CX, COLS, headers):
    ax.text(cx, 22.55, hdr, ha='center', va='center',
            fontsize=9, fontweight='bold', color=col, linespacing=1.4)

# ══════════════════════════════════════════════════════════════════════════════
# ROW DEFINITIONS  (cy, height, per-module label, sub-label)
# ══════════════════════════════════════════════════════════════════════════════
W = 3.0   # box width
GAP = 0.55  # gap between row bottom and next row top arrow start

# ---------- ① INPUT  (cy=21.7) -----------------------------------------------
R1_Y = 21.7
inputs = [
    (C_BLUE,   'Web URLs / Pages',     'Suspicious links & HTML'),
    (C_GREEN,  'Email / .eml File',    'Raw email with headers'),
    (C_ORANGE, 'Network Packets',      'Live capture / PCAP'),
    (C_PURPLE, 'Executable / Binary',  'PE · ELF · APK · ZIP'),
]
for cx, col, (_, lbl, sub) in zip(CX, COLS, inputs):
    rbox(ax, cx, R1_Y, W, 0.7, col, lbl, sub)

# arrows → home dashboard
for cx, col, _ in zip(CX, COLS, inputs):
    arr(ax, cx, R1_Y - 0.35, cx, R1_Y - 0.82, color=col)

# ---------- ② HOME DASHBOARD  (cy=20.65) -------------------------------------
R2_Y = 20.65
rbox(ax, 8.25, R2_Y, 13.5, 0.65, C_BLUE,
     'Home Dashboard  (React + Vite  :3000)',
     'Unified entry-point — routes user to each detection module', lsize=10)

for cx, col in zip(CX, COLS):
    arr(ax, cx, R2_Y - 0.33, cx, R2_Y - 0.80, color=col)

# ---------- ③ FRONTENDS  (cy=20.0 – 0.85 = 19.65 → use 19.55) ---------------
R3_Y = 19.55
fe = [
    (C_BLUE,   'Phishing Frontend',  ':5173 · React + Vite'),
    (C_GREEN,  'Email Frontend',     ':5174 · React + Vite'),
    (C_ORANGE, 'NIDS Frontend',      ':5175 · React + Vite'),
    (C_PURPLE, 'Malware Frontend',   ':5176 · React + Vite'),
]
for cx, col, (_, lbl, sub) in zip(CX, COLS, fe):
    rbox(ax, cx, R3_Y, W, 0.6, col, lbl, sub)

for cx, col in zip(CX, COLS):
    arr(ax, cx, R3_Y - 0.30, cx, R3_Y - 0.72, color=col)

# ---------- ④ BACKENDS  (cy=18.6) --------------------------------------------
R4_Y = 18.6
be = [
    (C_BLUE,   'Flask Backend',   ':8080 · REST API'),
    (C_GREEN,  'Flask Backend',   ':8000 · REST API'),
    (C_ORANGE, 'FastAPI Backend', ':8001 · REST API'),
    (C_PURPLE, 'FastAPI Backend', ':8001 · REST API'),
]
for cx, col, (_, lbl, sub) in zip(CX, COLS, be):
    rbox(ax, cx, R4_Y, W, 0.6, col, lbl, sub)

for cx, col in zip(CX, COLS):
    arr(ax, cx, R4_Y - 0.30, cx, R4_Y - 0.72, color=col)

# ---------- ⑤ FEATURE / INPUT PROCESSING  (cy=17.65) -------------------------
R5_Y = 17.65
feat = [
    (C_BLUE,   'Feature Extraction',      'URL · DOM · Hyperlinks · Text'),
    (C_GREEN,  'Email Feature Extraction','Header · Body · Links · NLP'),
    (C_ORANGE, 'Packet Feature Extraction','49 UNSW-NB15 features · Flow'),
    (C_PURPLE, 'Binary Processing',       'MD5/SHA1/SHA256 · String extract'),
]
for cx, col, (_, lbl, sub) in zip(CX, COLS, feat):
    rbox(ax, cx, R5_Y, W, 0.65, col, lbl, sub)

for cx, col in zip(CX, COLS):
    arr(ax, cx, R5_Y - 0.33, cx, R5_Y - 0.75, color=col)

# ---------- ⑥ FEATURE VECTOR / HASH  (cy=16.65) ------------------------------
R6_Y = 16.65
vec = [
    (C_BLUE,   'Feature Vector',      '87-dim numerical vector'),
    (C_GREEN,  'Feature Vector',      'TF-IDF + embedding vector'),
    (C_ORANGE, 'Feature Vector',      '49-dim normalised vector'),
    (C_PURPLE, 'Cryptographic Hashes','MD5 · SHA1 · SHA256'),
]
for cx, col, (_, lbl, sub) in zip(CX, COLS, vec):
    rbox(ax, cx, R6_Y, W, 0.58, col, lbl, sub)

# Phishing/Email/NIDS continue to train-test split; Malware forks to VT
for cx, col in zip(CX[:3], COLS[:3]):
    arr(ax, cx, R6_Y - 0.29, cx, R6_Y - 0.70, color=col)

# Malware → VirusTotal API (handled below in Detection section)
arr(ax, CX[3], R6_Y - 0.29, CX[3], R6_Y - 0.70, color=C_PURPLE)

# ---------- ⑦ TRAIN / TEST SPLIT  (cy=15.7)  [ML modules only] --------------
R7_Y = 15.7
split = [
    (C_BLUE,   'Train / Test Split', 'PhishTank · OpenPhish dataset'),
    (C_GREEN,  'Train / Test Split', 'Labelled email corpus'),
    (C_ORANGE, 'Train / Test Split', 'UNSW-NB15 CSV dataset'),
]
for cx, col, (_, lbl, sub) in zip(CX[:3], COLS[:3], split):
    rbox(ax, cx, R7_Y, W, 0.58, col, lbl, sub)

# Malware: string extraction box instead
rbox(ax, CX[3], R7_Y, W, 0.58, C_PURPLE,
     'String Extraction', 'ASCII · UTF-16LE · URLs · IPs · Registry')

for cx, col in zip(CX, COLS):
    arr(ax, cx, R7_Y - 0.29, cx, R7_Y - 0.70, color=col)

# ── PHASE BRACKET — Preprocessing ─────────────────────────────────────────
phase_bracket(ax, 'Preprocessing Phase', 21.35, 15.12, C_AMBER)

# ══════════════════════════════════════════════════════════════════════════════
# ── PHASE BRACKET — Model Training ────────────────────────────────────────
# ══════════════════════════════════════════════════════════════════════════════
phase_bracket(ax, 'Model Training Phase', 15.1, 12.55, C_GREEN)

# ---------- ⑧ ML MODEL / ENGINE  (cy=14.7) -----------------------------------
R8_Y = 14.7
models = [
    (C_BLUE,   'XGBoost Classifier',        'Gradient-boosted trees · 87 feats'),
    (C_GREEN,  'Multi-classifier Ensemble', 'Logistic Reg · SVM · NLP pipeline'),
    (C_ORANGE, 'TensorFlow / Keras DNN',    '3-layer MLP · dropout · softmax'),
    (C_PURPLE, 'VirusTotal API Engine',     'Upload file · fetch scan report'),
]
for cx, col, (_, lbl, sub) in zip(CX, COLS, models):
    rbox(ax, cx, R8_Y, W, 0.68, col, lbl, sub)

for cx, col in zip(CX, COLS):
    arr(ax, cx, R8_Y - 0.34, cx, R8_Y - 0.76, color=col)

# ---------- ⑨ ARTEFACTS  (cy=13.65) -----------------------------------------
R9_Y = 13.65
arts = [
    (C_BLUE,   'XGBoostClassifier.pickle.dat','Serialised model'),
    (C_GREEN,  'model_pipeline.pkl',          'Serialised pipeline'),
    (C_ORANGE, 'model.h5  +  artifacts/',     'Keras weights + scaler'),
    (C_PURPLE, 'Scan Report (JSON)',          '70+ AV engine verdicts'),
]
for cx, col, (_, lbl, sub) in zip(CX, COLS, arts):
    rbox(ax, cx, R9_Y, W, 0.6, col, lbl, sub)

for cx, col in zip(CX, COLS):
    arr(ax, cx, R9_Y - 0.30, cx, R9_Y - 0.72, color=col)

# ══════════════════════════════════════════════════════════════════════════════
# ── PHASE BRACKET — Detection ─────────────────────────────────────────────
# ══════════════════════════════════════════════════════════════════════════════
phase_bracket(ax, 'Detection Phase', 12.53, 9.30, C_ORANGE)

# ---------- ⑩ DETECTION MODULE  (cy=12.65 → 12.65) --------------------------
R10_Y = 12.6
det = [
    (C_BLUE,   'Detection Module', 'Predict · score URL'),
    (C_GREEN,  'Detection Module', 'Analyse email threat'),
    (C_ORANGE, 'Detection Module', 'Classify traffic category'),
    (C_PURPLE, 'Detection Module', 'Aggregate AV verdicts'),
]
for cx, col, (_, lbl, sub) in zip(CX, COLS, det):
    rbox(ax, cx, R10_Y, W, 0.62, col, lbl, sub)

for cx, col in zip(CX, COLS):
    arr(ax, cx, R10_Y - 0.31, cx, R10_Y - 0.73, color=col)

# ---------- ⑪ EXTERNAL ENRICHMENT  (cy=11.5) ---------------------------------
R11_Y = 11.5
# VirusTotal – shared by Email, NIDS, Malware
rbox(ax, 10.0, R11_Y, 2.4, 0.52, C_AMBER,  'VirusTotal API', 'File · URL · hash lookup')
# OpenRouter AI – Email verdict
rbox(ax, 7.0,  R11_Y, 2.2, 0.52, C_PURPLE, 'OpenRouter AI',  'LLM email verdict')
# SQLite cache – Email VT results
rbox(ax, 4.0,  R11_Y, 2.0, 0.52, C_GREEN,  'SQLite Cache',   'VT result caching')

# arrows into external services
arr(ax, CX[1], R10_Y - 0.31, 7.0,  R11_Y + 0.26, color=C_PURPLE, lw=1.2, rad= 0.1)
arr(ax, CX[1], R10_Y - 0.31, 4.0,  R11_Y + 0.26, color=C_GREEN,  lw=1.2, rad= 0.2)
arr(ax, CX[2], R10_Y - 0.31, 10.0, R11_Y + 0.26, color=C_AMBER,  lw=1.2, rad=-0.1)
arr(ax, CX[3], R10_Y - 0.31, 10.0, R11_Y + 0.26, color=C_AMBER,  lw=1.2, rad= 0.1)

# Malware also generates PDF report
rbox(ax, 13.5, R11_Y, 2.4, 0.52, C_PURPLE, 'PDF Report Gen', 'ReportLab · full AV report')
arr(ax, CX[3], R10_Y - 0.31, 13.5, R11_Y + 0.26, color=C_PURPLE, lw=1.2, rad=-0.1)

for cx, col in zip(CX, COLS):
    arr(ax, cx, R10_Y - 0.31, cx, R11_Y - 0.20, color=col, lw=0.8)  # ghost continuity

# ---------- ⑫ VERDICT  (cy=10.45) --------------------------------------------
R12_Y = 10.45
verd = [
    (C_BLUE,   'Verdict', 'Phishing / Legitimate + confidence %'),
    (C_GREEN,  'Verdict', 'Phishing / Spam / Clean + risk score'),
    (C_ORANGE, 'Verdict', 'Attack category + severity label'),
    (C_PURPLE, 'Verdict', 'Malware / Clean + threat name'),
]
for cx, col, (_, lbl, sub) in zip(CX, COLS, verd):
    rbox(ax, cx, R12_Y, W, 0.62, col, lbl, sub)

for cx, col in zip(CX, COLS):
    arr(ax, cx, R12_Y - 0.31, cx, R12_Y - 0.72, color=col)

# ---------- ⑬ FINAL OUTCOME  (cy=9.45) ---------------------------------------
R13_Y = 9.45
safe_threat = [
    (2.25,  C_GREEN,  '✓  Legitimate'),
    (3.75,  C_ORANGE, '✗  Phishing'),
    (5.75,  C_GREEN,  '✓  Clean Email'),
    (7.25,  C_ORANGE, '✗  Malicious'),
    (9.25,  C_GREEN,  '✓  Normal Traffic'),
    (10.75, C_ORANGE, '✗  Intrusion'),
    (12.75, C_GREEN,  '✓  Clean File'),
    (14.25, C_ORANGE, '✗  Malware'),
]
for cx, col, lbl in safe_threat:
    rbox(ax, cx, R13_Y, 1.4, 0.48, col, lbl, lsize=7.5)

# ══════════════════════════════════════════════════════════════════════════════
# LEGEND
# ══════════════════════════════════════════════════════════════════════════════
legend = [
    (C_BLUE,   'Phishing Website Module'),
    (C_GREEN,  'Email Phishing Module'),
    (C_ORANGE, 'NIDS Module'),
    (C_PURPLE, 'Malware Analysis Module'),
    (C_AMBER,  'External API / Service'),
]
lx, ly = 0.4, 8.6
ax.text(lx, ly, 'Legend', color=C_TEXT, fontsize=9, fontweight='bold')
for i, (lc, lt) in enumerate(legend):
    ry = ly - 0.46 * (i + 1)
    rect = FancyBboxPatch((lx, ry - 0.13), 0.36, 0.28,
                          boxstyle="round,pad=0.02",
                          facecolor=lc + '44', edgecolor=lc, lw=1.3, zorder=3)
    ax.add_patch(rect)
    ax.text(lx + 0.52, ry + 0.01, lt, color=C_DIM, fontsize=8, va='center', zorder=4)

# ══════════════════════════════════════════════════════════════════════════════
# SAVE
# ══════════════════════════════════════════════════════════════════════════════
plt.tight_layout(pad=0.4)
out = 'architecture_flowchart.png'
plt.savefig(out, dpi=180, bbox_inches='tight', facecolor=fig.get_facecolor())
print(f"Saved: {out}")
