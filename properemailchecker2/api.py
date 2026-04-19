"""
PhishGuard - api.py
Flask backend that serves ML predictions to the React frontend.
"""

import os, re, pickle, json, ssl, warnings, time
import numpy as np
from flask import Flask, request, jsonify
from flask_cors import CORS

warnings.filterwarnings("ignore")

# ── NLTK setup ────────────────────────────────────────────────────────────────
import ssl
ssl._create_default_https_context = ssl._create_unverified_context
import nltk
for pkg in ("punkt", "punkt_tab", "stopwords"):
    nltk.download(pkg, quiet=True)
from nltk.corpus import stopwords
from nltk.tokenize import word_tokenize
from bs4 import BeautifulSoup, MarkupResemblesLocatorWarning
warnings.filterwarnings("ignore", category=MarkupResemblesLocatorWarning)

# ── Config ────────────────────────────────────────────────────────────────────
MODELS_DIR  = "models"
DATA_DIR    = "data"
MODEL_NAMES = ["Logistic_Regression", "Random_Forest", "SVM", "XGBoost"]
THRESHOLD   = 0.5

STOP_WORDS = set(stopwords.words("english"))
URL_RE     = re.compile(r"https?://\S+|www\.\S+", re.I)
EMAIL_RE   = re.compile(r"\S+@\S+")
NUM_RE     = re.compile(r"\b\d+\b")
NOISE_RE   = re.compile(r"[^a-z\s]")


def clean_text(text: str) -> str:
    text = BeautifulSoup(text, "html.parser").get_text()
    text = text.lower()
    text = URL_RE.sub(" url ", text)
    text = EMAIL_RE.sub(" email ", text)
    text = NUM_RE.sub(" num ", text)
    text = NOISE_RE.sub(" ", text)
    tokens = word_tokenize(text)
    tokens = [t for t in tokens if t not in STOP_WORDS and len(t) > 1]
    return " ".join(tokens)


# ── Load models at startup ────────────────────────────────────────────────────
print("Loading TF-IDF and models …")
with open(f"{MODELS_DIR}/tfidf.pkl", "rb") as f:
    tfidf = pickle.load(f)

with open(f"{DATA_DIR}/label_encoder.pkl", "rb") as f:
    le = pickle.load(f)

models = {}
for name in MODEL_NAMES:
    path = f"{MODELS_DIR}/{name}.pkl"
    if os.path.exists(path):
        with open(path, "rb") as f:
            models[name] = pickle.load(f)
        print(f"  Loaded {name}")

best_model_name = None
if os.path.exists("best_model.json"):
    with open("best_model.json") as f:
        cfg = json.load(f)
    best_model_name = cfg["best_model"].replace(" ", "_")

print(f"  Best model: {best_model_name}")
print("  Ready!\n")

# ── Flask app ─────────────────────────────────────────────────────────────────
app = Flask(__name__)
CORS(app)


@app.route("/api/config")
def config():
    return jsonify({
        "models_loaded": list(models.keys()),
        "best_model":    best_model_name,
        "total_models":  len(models),
    })


@app.route("/api/analyze", methods=["POST"])
def analyze():
    start = time.time()

    raw_email = request.form.get("raw_email", "").strip()
    if not raw_email:
        return jsonify({"error": "No email text provided."}), 400

    if len(raw_email) < 10:
        return jsonify({"error": "Email text too short to analyze."}), 400

    cleaned = clean_text(raw_email)
    if not cleaned.strip():
        return jsonify({"error": "Email is empty after cleaning."}), 400

    X = tfidf.transform([cleaned])

    model_results = []
    votes_phishing = 0

    for name, model in models.items():
        prob      = model.predict_proba(X)[0]
        phish_p   = float(prob[0])   # index 0 = Phishing Email
        safe_p    = float(prob[1])
        label     = "Phishing" if phish_p >= THRESHOLD else "Safe"
        is_best   = (name == best_model_name)

        if label == "Phishing":
            votes_phishing += 1

        model_results.append({
            "name":       name.replace("_", " "),
            "verdict":    label,
            "phishing_pct": round(phish_p * 100, 1),
            "safe_pct":     round(safe_p  * 100, 1),
            "is_best":    is_best,
        })

    total          = len(models)
    ensemble_label = "Phishing" if votes_phishing > total / 2 else "Safe"
    best_result    = next((r for r in model_results if r["is_best"]), model_results[0])

    # severity level for badge
    if ensemble_label == "Phishing":
        level = "error"
        label_text = "PHISHING DETECTED"
    elif votes_phishing > 0:
        level = "warning"
        label_text = "SUSPICIOUS"
    else:
        level = "success"
        label_text = "SAFE EMAIL"

    duration = round(time.time() - start, 3)

    return jsonify({
        "_severity": {"level": level, "label": label_text},
        "Information": {
            "Status":          "Completed",
            "DurationSeconds": duration,
            "WordCount":       len(raw_email.split()),
            "CleanedTokens":   len(cleaned.split()),
        },
        "Ensemble": {
            "verdict":         ensemble_label,
            "votes_phishing":  votes_phishing,
            "votes_safe":      total - votes_phishing,
            "total_models":    total,
        },
        "BestModel": best_result,
        "Models":    model_results,
    })


if __name__ == "__main__":
    app.run(port=5000, debug=False)
