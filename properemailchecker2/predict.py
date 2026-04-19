"""
PhishGuard - predict.py
Enter any email text and get predictions from all 4 trained ML models.
"""

import os, re, pickle, json, warnings
import numpy as np
warnings.filterwarnings("ignore")

from bs4 import BeautifulSoup, MarkupResemblesLocatorWarning
warnings.filterwarnings("ignore", category=MarkupResemblesLocatorWarning)

import nltk, ssl
ssl._create_default_https_context = ssl._create_unverified_context
for pkg in ("punkt", "punkt_tab", "stopwords"):
    nltk.download(pkg, quiet=True)
from nltk.corpus import stopwords
from nltk.tokenize import word_tokenize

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


# ── Load TF-IDF and models ────────────────────────────────────────────────────
print("\nLoading models …")
with open(f"{MODELS_DIR}/tfidf.pkl", "rb") as f:
    tfidf = pickle.load(f)

models = {}
for name in MODEL_NAMES:
    path = f"{MODELS_DIR}/{name}.pkl"
    if os.path.exists(path):
        with open(path, "rb") as f:
            models[name] = pickle.load(f)
        print(f"  Loaded {name}")
    else:
        print(f"  WARNING: {name}.pkl not found — skipping.")

# Load best model info if available
best_model_name = None
if os.path.exists("best_model.json"):
    with open("best_model.json") as f:
        cfg = json.load(f)
    best_model_name = cfg["best_model"].replace(" ", "_")

print(f"\n  Best model: {best_model_name or 'unknown'}")
print("  Ready!\n")


def predict_email(email_text: str):
    cleaned = clean_text(email_text)
    if not cleaned.strip():
        print("  [!] Email text is empty after cleaning.")
        return

    X = tfidf.transform([cleaned])

    print("\n" + "="*55)
    print("  PREDICTION RESULTS")
    print("="*55)

    votes_phishing = 0
    best_prob      = None

    for name, model in models.items():
        prob     = model.predict_proba(X)[0]
        phish_p  = prob[0]   # index 0 = Phishing Email (LabelEncoder sorts alphabetically)
        safe_p   = prob[1]
        label    = "PHISHING" if phish_p >= THRESHOLD else "SAFE"
        marker   = " ★ BEST" if name == best_model_name else ""

        print(f"  {name.replace('_',' '):<22}{marker}")
        print(f"    Verdict    : {'🚨 ' + label if label == 'PHISHING' else '✅ ' + label}")
        print(f"    Phishing % : {phish_p*100:.1f}%")
        print(f"    Safe     % : {safe_p*100:.1f}%")
        print()

        if label == "PHISHING":
            votes_phishing += 1
        if name == best_model_name:
            best_prob = phish_p

    # ── Ensemble vote ─────────────────────────────────────────────────────────
    total   = len(models)
    verdict = "PHISHING" if votes_phishing > total / 2 else "SAFE"
    print("-"*55)
    print(f"  ENSEMBLE VOTE  : {votes_phishing}/{total} models say PHISHING")
    print(f"  FINAL VERDICT  : {'🚨 PHISHING EMAIL' if verdict == 'PHISHING' else '✅ SAFE EMAIL'}")
    if best_prob is not None:
        print(f"  BEST MODEL CONF: {best_prob*100:.1f}% phishing probability")
    print("="*55 + "\n")


# ── Interactive loop ──────────────────────────────────────────────────────────
print("PhishGuard — Email Phishing Detector")
print("Paste your email text, then press Enter twice to predict.")
print("Type 'quit' to exit.\n")

while True:
    print("─"*55)
    print("Paste email text (press Enter twice when done):")
    lines = []
    while True:
        try:
            line = input()
        except EOFError:
            break
        if line.lower() == "quit":
            print("Exiting PhishGuard. Goodbye!")
            exit(0)
        if line == "" and lines and lines[-1] == "":
            break
        lines.append(line)

    email_text = "\n".join(lines).strip()
    if not email_text:
        print("  [!] No text entered. Try again.\n")
        continue

    predict_email(email_text)
