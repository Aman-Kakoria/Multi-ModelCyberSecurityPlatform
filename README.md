<div align="center">

# 🔐 Multi-Model CyberSecurity Platform

**A unified, AI-powered cybersecurity suite with three independent detection modules — all accessible from a single home dashboard.**

[![React](https://img.shields.io/badge/React-18-61DAFB?style=flat-square&logo=react)](https://react.dev/)
[![Vite](https://img.shields.io/badge/Vite-5-646CFF?style=flat-square&logo=vite)](https://vitejs.dev/)
[![Python](https://img.shields.io/badge/Python-3.10+-3776AB?style=flat-square&logo=python)](https://python.org/)
[![Flask](https://img.shields.io/badge/Flask-3.x-000000?style=flat-square&logo=flask)](https://flask.palletsprojects.com/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.100+-009688?style=flat-square&logo=fastapi)](https://fastapi.tiangolo.com/)
[![TensorFlow](https://img.shields.io/badge/TensorFlow-2.12+-FF6F00?style=flat-square&logo=tensorflow)](https://tensorflow.org/)

</div>

---

## 📋 Table of Contents

- [Overview](#-overview)
- [Modules](#-modules)
- [Architecture](#-architecture)
- [Project Structure](#-project-structure)
- [Prerequisites](#-prerequisites)
- [Installation](#-installation)
- [Running the Platform](#-running-the-platform)
- [Port Reference](#-port-reference)
- [Tech Stack](#-tech-stack)

---

## 🌐 Overview

The **Multi-Model CyberSecurity Platform** brings together three separate machine-learning security tools under one React home page. Each module runs its own frontend and backend independently — no port collisions, no shared state — and is reachable with a single click from the dashboard at `http://localhost:3000`.

<div align="center">

| Module | Technology | Port |
|---|---|---|
| 🏠 Home Dashboard | React + Vite | 3000 |
| 🌐 Phishing Website Detection | XGBoost + Flask | 5173 / 8080 |
| 📧 Email Phishing Detection | NLP + Flask | 5174 / 8000 |
| 🛡️ Network Intrusion & Malware | TensorFlow + FastAPI | 5175 / 8001 |

</div>

---

## 🧩 Modules

### 🌐 1. Phishing Website Detection
Detects malicious URLs using a trained **XGBoost classifier** on 30+ URL-based features (domain age, WHOIS data, IP presence, URL length, special character ratios, etc.).

**Key Features:**
- Paste any URL and get an instant phishing/legitimate verdict
- Confidence score with probability breakdown
- Feature extraction from live URLs using WHOIS & DNS lookups
- Trained on PhishTank + legitimate URL datasets

**Backend:** Flask REST API on `:8080`  
**Frontend:** React + Vite on `:5173`

---

### 📧 2. Email Phishing Detection (V3)
Multi-layered email analysis engine that inspects headers, body content, attachments, and optionally queries **VirusTotal** and an **AI model** for assessment.

**Key Features:**
- Upload `.eml` / `.msg` files or paste raw email text
- SPF / DKIM / DMARC authentication parsing
- Typosquatting detection on sender domains and links
- URL extraction and suspicious pattern analysis
- Attachment hashing (MD5 / SHA1 / SHA256)
- OCR on image attachments (requires Tesseract)
- VirusTotal integration (optional — requires API key)
- AI-powered verdict via OpenRouter (optional — requires API key)
- SQLite caching to avoid redundant VT API calls

**Backend:** Flask REST API on `:8000`  
**Frontend:** React + Vite on `:5174`

---

### 🛡️ 3. Network Intrusion Detection & Malware Analysis (NIDS)
Dual-purpose module using **deep learning (TensorFlow)** for network traffic classification and static **malware analysis** with optional VirusTotal scanning.

**Key Features:**
- Manual network traffic feature input with live prediction
- Demo mode with pre-built attack scenarios
- Batch CSV upload for bulk classification
- Detects: Exploits, Reconnaissance, Generic attacks vs Normal traffic
- Malware file analysis: hashes, string extraction, PE imports, URL/IP extraction
- VirusTotal file scan integration (optional — requires API key)
- PDF report generation for malware analysis

**Training Dataset:** UNSW-NB15  
**Backend:** FastAPI on `:8001`  
**Frontend:** React + Vite on `:5175`

---

## 🏗️ Architecture

```
cybersecurityplatform/
│
├── home/                          ← React dashboard (port 3000)
│   └── src/App.jsx                   Links to all 3 modules
│
├── Phishing-Website-Detection-main/
│   ├── api.py                     ← Flask backend (port 8080)
│   ├── phishing-frontend/         ← React frontend (port 5173)
│   └── XGBoostClassifier.pickle.dat
│
├── email-phishing-detection_V3-master/
│   ├── api.py                     ← Flask backend (port 8000)
│   ├── frontend/                  ← React frontend (port 5174)
│   └── src/                          Analysis engine
│
├── nidsclaude/
│   ├── api.py                     ← FastAPI backend (port 8001)
│   ├── frontend/                  ← React + TypeScript frontend (port 5175)
│   └── artifacts/                    Trained TensorFlow model
│
├── start-all.sh                   ← Start all 7 services
└── stop-all.sh                    ← Stop all services & free ports
```

---

## ✅ Prerequisites

Make sure the following are installed on your system:

| Tool | Version | Install |
|---|---|---|
| Node.js | 18+ | https://nodejs.org |
| Python | 3.10+ | https://python.org |
| pip | latest | bundled with Python |
| Tesseract OCR *(optional)* | any | `brew install tesseract` (macOS) |

---

## 📦 Installation

### 1. Clone the repository
```bash
git clone https://github.com/harshprakash23/Multi-ModelCyberSecurityPlatform.git
cd Multi-ModelCyberSecurityPlatform
```

### 2. Install frontend dependencies
```bash
cd home && npm install && cd ..
cd Phishing-Website-Detection-main/phishing-frontend && npm install && cd ../..
cd email-phishing-detection_V3-master/frontend && npm install && cd ../..
cd nidsclaude/frontend && npm install && cd ../..
```

### 3. Install Python dependencies
```bash
pip install -r Phishing-Website-Detection-main/requirements.txt
pip install -r email-phishing-detection_V3-master/requirements.txt
pip install -r nidsclaude/requirements.txt
```

> **Note:** Installation only needs to be done once.

---

## 🚀 Running the Platform

### Start everything (one command)
```bash
./start-all.sh
```

This launches all 7 services (3 backends + 3 frontends + home) and opens the dashboard at `http://localhost:3000` automatically.

### Stop everything
```bash
./stop-all.sh
```

Kills all processes and frees all ports cleanly.

---

## 🔌 Port Reference

| Service | URL | Notes |
|---|---|---|
| **Home Dashboard** | http://localhost:3000 | Entry point |
| Phishing Website Frontend | http://localhost:5173 | Proxies `/api` → `:8080` |
| Phishing Website Backend | http://localhost:8080 | Flask |
| Email Phishing Frontend | http://localhost:5174 | Proxies `/api` → `:8000` |
| Email Phishing Backend | http://localhost:8000 | Flask |
| NIDS Frontend | http://localhost:5175 | Proxies `/api` → `:8001` |
| NIDS Backend | http://localhost:8001 | FastAPI |

---

## 🛠️ Tech Stack

### Frontend
| Tool | Purpose |
|---|---|
| React 18 | UI framework |
| Vite | Dev server & bundler |
| Axios | HTTP requests |
| TypeScript | NIDS frontend (type safety) |

### Backend
| Tool | Purpose |
|---|---|
| Flask 3.x | Phishing Website & Email backends |
| FastAPI | NIDS / Malware backend |
| Uvicorn | ASGI server for FastAPI |

### Machine Learning
| Tool | Purpose |
|---|---|
| XGBoost | Phishing URL classification |
| TensorFlow / Keras | Network intrusion detection |
| scikit-learn | Preprocessing, evaluation |
| pandas / numpy | Data processing |

### Security & Analysis
| Tool | Purpose |
|---|---|
| dnspython | DMARC / DNS lookups |
| python-Levenshtein | Typosquatting detection |
| pytesseract | OCR on email image attachments |
| aiosqlite | VirusTotal result caching |
| extract-msg | Microsoft Outlook `.msg` parsing |

---

<div align="center">

Made with ❤️ for cybersecurity research and education.

</div>
