"""
PhishGuard - preprocess.py
Cleans, tokenizes, and splits the phishing email dataset.
"""

import os, re, pickle, ssl, warnings
import numpy as np
import pandas as pd
from bs4 import BeautifulSoup, MarkupResemblesLocatorWarning
from nltk.corpus import stopwords
from nltk.tokenize import word_tokenize
import nltk

ssl._create_default_https_context = ssl._create_unverified_context
warnings.filterwarnings("ignore", category=MarkupResemblesLocatorWarning)
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import LabelEncoder
from tensorflow.keras.preprocessing.text import Tokenizer
from tensorflow.keras.preprocessing.sequence import pad_sequences

# ── Config ────────────────────────────────────────────────────────────────────
DATA_PATH   = "Phishing_Email.csv"
OUTPUT_DIR  = "data"
MAX_WORDS   = 30_000   # vocab size
MAX_LEN     = 300      # padded sequence length
TEST_SIZE   = 0.20
RANDOM_SEED = 42

os.makedirs(OUTPUT_DIR, exist_ok=True)

# ── NLTK assets ───────────────────────────────────────────────────────────────
for pkg in ("punkt", "punkt_tab", "stopwords"):
    nltk.download(pkg, quiet=True)

STOP_WORDS = set(stopwords.words("english"))

# ── Helpers ───────────────────────────────────────────────────────────────────
URL_RE    = re.compile(r"https?://\S+|www\.\S+", re.I)
EMAIL_RE  = re.compile(r"\S+@\S+")
NUM_RE    = re.compile(r"\b\d+\b")
NOISE_RE  = re.compile(r"[^a-z\s]")
WS_RE     = re.compile(r"\s+")


def clean_text(text: str) -> str:
    text = BeautifulSoup(text, "html.parser").get_text()   # strip HTML
    text = text.lower()
    text = URL_RE.sub(" url ", text)                        # replace URLs
    text = EMAIL_RE.sub(" email ", text)                    # replace emails
    text = NUM_RE.sub(" num ", text)                        # replace numbers
    text = NOISE_RE.sub(" ", text)                          # remove punctuation
    tokens = word_tokenize(text)
    tokens = [t for t in tokens if t not in STOP_WORDS and len(t) > 1]
    return " ".join(tokens)


# ── Load & basic clean ────────────────────────────────────────────────────────
print("Loading dataset …")
df = pd.read_csv(DATA_PATH, index_col=0)
print(f"  Raw shape: {df.shape}")

df.dropna(subset=["Email Text"], inplace=True)
df.drop_duplicates(subset=["Email Text"], inplace=True)
print(f"  After dedup/dropna: {df.shape}")
print(f"  Label distribution:\n{df['Email Type'].value_counts()}\n")

# ── Encode labels ─────────────────────────────────────────────────────────────
le = LabelEncoder()
df["label"] = le.fit_transform(df["Email Type"])
# Phishing Email → 0 or 1 depending on sort order; print mapping for clarity
print("Label mapping:", dict(zip(le.classes_, le.transform(le.classes_))))

# ── Clean text ────────────────────────────────────────────────────────────────
print("Cleaning text (this may take ~30 s) …")
df["clean"] = df["Email Text"].apply(clean_text)

# ── Train / test split ────────────────────────────────────────────────────────
X = df["clean"].values
y = df["label"].values

X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=TEST_SIZE, random_state=RANDOM_SEED, stratify=y
)
print(f"\nTrain size : {len(X_train)}")
print(f"Test  size : {len(X_test)}")

# ── Tokenize ──────────────────────────────────────────────────────────────────
print("\nFitting tokenizer …")
tokenizer = Tokenizer(num_words=MAX_WORDS, oov_token="<OOV>")
tokenizer.fit_on_texts(X_train)           # fit ONLY on training data

X_train_seq = tokenizer.texts_to_sequences(X_train)
X_test_seq  = tokenizer.texts_to_sequences(X_test)

X_train_pad = pad_sequences(X_train_seq, maxlen=MAX_LEN, padding="post", truncating="post")
X_test_pad  = pad_sequences(X_test_seq,  maxlen=MAX_LEN, padding="post", truncating="post")

print(f"\nX_train shape : {X_train_pad.shape}")
print(f"X_test  shape : {X_test_pad.shape}")
print(f"y_train shape : {y_train.shape}")
print(f"y_test  shape : {y_test.shape}")
print(f"Vocab size    : {min(MAX_WORDS, len(tokenizer.word_index)+1)}")

# ── Save ──────────────────────────────────────────────────────────────────────
np.save(f"{OUTPUT_DIR}/X_train.npy", X_train_pad)
np.save(f"{OUTPUT_DIR}/X_test.npy",  X_test_pad)
np.save(f"{OUTPUT_DIR}/y_train.npy", y_train)
np.save(f"{OUTPUT_DIR}/y_test.npy",  y_test)

# Raw cleaned text — needed by ML train.py for TF-IDF
np.save(f"{OUTPUT_DIR}/X_train_text.npy", X_train)
np.save(f"{OUTPUT_DIR}/X_test_text.npy",  X_test)

with open(f"{OUTPUT_DIR}/tokenizer.pkl", "wb") as f:
    pickle.dump(tokenizer, f)

with open(f"{OUTPUT_DIR}/label_encoder.pkl", "wb") as f:
    pickle.dump(le, f)

# Save config so train.py can load it
import json
cfg = {"MAX_WORDS": MAX_WORDS, "MAX_LEN": MAX_LEN}
with open(f"{OUTPUT_DIR}/config.json", "w") as f:
    json.dump(cfg, f)

print(f"\nAll arrays and tokenizer saved to '{OUTPUT_DIR}/'")
print("Preprocessing complete!")
