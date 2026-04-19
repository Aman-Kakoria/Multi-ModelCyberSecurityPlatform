<div align="center">

# 🔐 Multi-Model CyberSecurity Platform

**A unified, AI-powered cybersecurity suite with four independent detection modules — all accessible from a single home dashboard.**

[![React](https://img.shields.io/badge/React-19-61DAFB?style=flat-square&logo=react)](https://react.dev/)
[![Vite](https://img.shields.io/badge/Vite-8-646CFF?style=flat-square&logo=vite)](https://vitejs.dev/)
[![Python](https://img.shields.io/badge/Python-3.10+-3776AB?style=flat-square&logo=python)](https://python.org/)
[![Flask](https://img.shields.io/badge/Flask-3.x-000000?style=flat-square&logo=flask)](https://flask.palletsprojects.com/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.100+-009688?style=flat-square&logo=fastapi)](https://fastapi.tiangolo.com/)
[![TensorFlow](https://img.shields.io/badge/TensorFlow-2.12+-FF6F00?style=flat-square&logo=tensorflow)](https://tensorflow.org/)

</div>

---

## 📋 Table of Contents

- [Overview](#-overview)
- [Screenshots](#-screenshots)
- [Modules](#-modules)
- [Project Structure](#-project-structure)
- [Prerequisites](#-prerequisites)
- [Installation](#-installation)
- [Running the Platform](#-running-the-platform)
- [Port Reference](#-port-reference)
- [Tech Stack](#-tech-stack)

---

## 🌐 Overview

The **Multi-Model CyberSecurity Platform** brings together four separate machine-learning security tools under one React home page. Each module runs its own frontend and backend independently — no port collisions, no shared state — and is reachable with a single click from the dashboard at `http://localhost:3000`.

<div align="center">

| Module | Technology | Frontend | API |
|---|---|---|---|
| 🏠 Home Dashboard | React + Vite | :3000 | — |
| 🌐 Phishing Website Detection | MLP + Flask | :5173 | :8080 |
| 📧 Email Phishing Detection | 4× ML Models + Flask | :5174 | :5000 |
| 🛡️ Network Intrusion Detection | TensorFlow + FastAPI | :5175 | :8001 |
| 🦠 Malware Detection | 9× ML Models + FastAPI | :5176 | :8000 |

</div>

---

## 📸 Screenshots

### 🏠 Home Dashboard
![Home Dashboard](screenshot_home.png)

### 🌐 Phishing Website Detection
![Phishing Website Detection](screenshot_phishing.png)

### 📧 Email Phishing Detection (PhishGuard)
![Email Phishing Detection](screenshot_email.png)

### 🛡️ Network Intrusion Detection System
![NIDS Dashboard](screenshot_nids.png)

### 🦠 Malware Detector
![Malware Detection](screenshot_malware.png)

---

## 🧩 Modules

### 🌐 1. Phishing Website Detection
Detects malicious URLs using a trained **MLP classifier** on URL-based features (domain structure, path patterns, special characters, etc.).

**Key Features:**
- Paste any URL and get an instant phishing / legitimate verdict
- Confidence score with visual feedback
- Lightweight React + Flask stack

**Backend:** Flask REST API on `:8080`
**Frontend:** React + Vite on `:5173`
**Folder:** `Phishing-Website-Detection-main/`

---

### 📧 2. Email Phishing Detection — PhishGuard
Multi-model email analysis engine that processes raw email text through **4 ML classifiers simultaneously** and returns an ensemble verdict.

**Key Features:**
- Paste raw email content (headers + body) for instant analysis
- 4 models vote on every email: Logistic Regression, Random Forest, SVM (best), XGBoost
- Per-model verdict + probability breakdown
- Trained on labeled phishing email dataset (`Phishing_Email.csv`)
- LSTM deep-learning model also available

**Models:** Logistic Regression · Random Forest · SVM · XGBoost · LSTM
**Backend:** Flask REST API on `:5000`
**Frontend:** React + Vite on `:5174`
**Folder:** `properemailchecker2/`

---

### 🛡️ 3. Network Intrusion Detection System (NIDS)
Classifies network traffic flows in real time using a **Keras deep learning model** trained on the UNSW-NB15 dataset.

**Key Features:**
- **Demo Mode** — live streaming simulation with configurable attack probability and speed
- **Batch Mode** — upload a CSV of network flows for bulk classification
- **Manual Input** — enter individual feature values with scenario templates
- Detects 4 traffic classes: Normal, Generic, Exploits, Reconnaissance
- Live KPI dashboard: total flows, attacks, attack rate, model accuracy
- Real-time confidence chart and detection feed

**Dataset:** UNSW-NB15 · **Accuracy:** 93.40%
**Backend:** FastAPI (Uvicorn) on `:8001`
**Frontend:** React + TypeScript + Vite on `:5175`
**Folder:** `nidsclaude/`

---

### 🦠 4. Malware Detector
Classifies Windows PE files as **Malware or Benign** using **9 ML models in parallel** based on static import features.

**Key Features:**
- Upload a CSV file (PE import feature format matching `top_1000_pe_imports.csv`)
- All 9 models predict Malware / Benign for every row simultaneously
- Side-by-side model comparison view
- Dataset: Top-1000 PE Imports (IEEE Dataport, 2019)

**Models:** KNN · SVM · Decision Tree · Random Forest · Extra Trees · Gradient Boosting · AdaBoost · Naive Bayes · Logistic Regression
**Backend:** FastAPI (Uvicorn) on `:8000`
**Frontend:** React + Vite on `:5176`
**Folder:** `propermalware/`

---

## 🏗️ Project Structure

```
cybersecurityplatform/
│
├── home/                              ← React dashboard (port 3000)
│   └── src/App.jsx                       Links to all 4 modules
│
├── Phishing-Website-Detection-main/   ← Module 1
│   ├── api.py                         ← Flask backend (port 8080)
│   └── phishing-frontend/             ← React frontend (port 5173)
│
├── properemailchecker2/               ← Module 2
│   ├── api.py                         ← Flask backend (port 5000)
│   ├── models/                           Trained ML models (.pkl, .keras)
│   └── frontend/                      ← React frontend (port 5174)
│
├── nidsclaude/                        ← Module 3
│   ├── api.py                         ← FastAPI backend (port 8001)
│   ├── artifacts/                        Trained TensorFlow/Keras model
│   └── frontend/                      ← React + TypeScript frontend (port 5175)
│
├── propermalware/                     ← Module 4
│   ├── backend.py                     ← FastAPI backend (port 8000)
│   ├── processed/                        Feature selector + column list
│   ├── models/                           9 trained ML model (.pkl) files
│   └── frontend/                      ← React frontend (port 5176)
│
├── start-all.sh                       ← Start all 9 services with one command
└── stop-all.sh                        ← Stop all services and free ports
```

---

## ✅ Prerequisites

Make sure the following are installed:

| Tool | Version | Install |
|---|---|---|
| Node.js | 18+ | https://nodejs.org |
| npm | 9+ | bundled with Node.js |
| Python | 3.10+ | https://python.org |
| pip | latest | bundled with Python |

---

## 📦 Installation

### Step 1 — Clone the repository
```bash
git clone <your-repo-url>
cd cybersecurityplatform
```

### Step 2 — Install all frontend dependencies
```bash
# Home dashboard
cd home && npm install && cd ..

# Phishing Website Detection
cd Phishing-Website-Detection-main/phishing-frontend && npm install && cd ../..

# Email Phishing Detection
cd properemailchecker2/frontend && npm install && cd ../..

# Network Intrusion Detection
cd nidsclaude/frontend && npm install && cd ../..

# Malware Detection
cd propermalware/frontend && npm install && cd ../..
```

### Step 3 — Install all Python dependencies
```bash
# Phishing Website Detection
pip install -r Phishing-Website-Detection-main/requirements.txt

# Email Phishing Detection
pip install -r properemailchecker2/requirements.txt

# Network Intrusion Detection
pip install -r nidsclaude/requirements.txt

# Malware Detection
pip install -r propermalware/requirements.txt
```

> **Note:** Installation only needs to be done once.

---

## 🚀 Running the Platform

### Start everything (one command)
```bash
./start-all.sh
```

This launches all **9 services** (4 backends + 4 frontends + home) in the background and automatically opens the dashboard at `http://localhost:3000`.

Logs for each service are written to `.logs/` in the project root.

### Stop everything
```bash
./stop-all.sh
```

Kills all processes and frees all ports cleanly.

### Start individual modules manually

**Home Dashboard**
```bash
cd home && npm run dev
```

**Phishing Website Detection**
```bash
# Terminal 1 — backend
cd Phishing-Website-Detection-main && python api.py

# Terminal 2 — frontend
cd Phishing-Website-Detection-main/phishing-frontend && npm run dev
```

**Email Phishing Detection**
```bash
# Terminal 1 — backend
cd properemailchecker2 && python api.py

# Terminal 2 — frontend
cd properemailchecker2/frontend && npm run dev
```

**Network Intrusion Detection**
```bash
# Terminal 1 — backend
cd nidsclaude && uvicorn api:app --reload --port 8001

# Terminal 2 — frontend
cd nidsclaude/frontend && npm run dev
```

**Malware Detection**
```bash
# Terminal 1 — backend
cd propermalware && uvicorn backend:app --reload --port 8000

# Terminal 2 — frontend
cd propermalware/frontend && npm run dev
```

---

## 🔌 Port Reference

| Service | URL | Notes |
|---|---|---|
| **Home Dashboard** | http://localhost:3000 | Entry point — links to all modules |
| Phishing Website Frontend | http://localhost:5173 | Proxies `/api` → `:8080` |
| Phishing Website Backend | http://localhost:8080 | Flask |
| Email Phishing Frontend | http://localhost:5174 | Proxies `/api` → `:5000` |
| Email Phishing Backend | http://localhost:5000 | Flask |
| NIDS Frontend | http://localhost:5175 | Proxies `/api` → `:8001` |
| NIDS Backend | http://localhost:8001 | FastAPI / Uvicorn |
| Malware Frontend | http://localhost:5176 | Calls `:8000` directly |
| Malware Backend | http://localhost:8000 | FastAPI / Uvicorn |

---

## 🛠️ Tech Stack

### Frontend
| Tool | Purpose |
|---|---|
| React 19 | UI framework for all modules |
| Vite 8 | Dev server and bundler |
| TypeScript | NIDS frontend (type safety) |
| Axios | HTTP client (email module) |
| Recharts | Charts and graphs (NIDS) |

### Backend
| Tool | Purpose |
|---|---|
| Flask 3.x | Phishing Website and Email Phishing backends |
| FastAPI | NIDS and Malware backends |
| Uvicorn | ASGI server for FastAPI |

### Machine Learning
| Tool | Purpose |
|---|---|
| scikit-learn | Logistic Regression, SVM, Random Forest, KNN, etc. |
| XGBoost | Email phishing and URL classification |
| TensorFlow / Keras | Network intrusion deep learning model |
| NLTK | Text preprocessing for email analysis |
| BeautifulSoup | HTML parsing in email body |
| joblib | Model serialization / loading |
| pandas / numpy | Data processing |

---

<div align="center">

Made with ❤️ for cybersecurity research and education.

</div>
