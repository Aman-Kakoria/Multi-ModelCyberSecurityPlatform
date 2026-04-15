"""
api.py - Flask REST API for the Email Phishing Detector
Replaces streamlit_app.py as the backend interface for the React frontend.
"""

import asyncio
import json
import os
import tempfile
from pathlib import Path

from flask import Flask, request, jsonify, Response
from flask_cors import CORS

from config.config import CONFIG
from main import run_full_email_analysis

app = Flask(__name__)
CORS(app)  # Allow React dev server to call the API


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _severity_badge(results: dict) -> dict:
    """Derive a severity label from analysis results (mirrors streamlit_app logic)."""
    info = results.get("Information", {})
    ai = results.get("Analysis", {}).get("AI_Analysis", {})
    headers = results.get("Analysis", {}).get("Headers", {})
    body = results.get("Analysis", {}).get("Body", {})
    attachments = results.get("Analysis", {}).get("Attachments", {})

    suspicious_headers = headers.get("Suspicious_Headers", [])
    suspicious_body = body.get("Suspicious_Elements", [])
    suspicious_attachments = attachments.get("Suspicious_Indicators", [])

    total_suspicious = (
        len(suspicious_headers) + len(suspicious_body) + len(suspicious_attachments)
    )

    # Analysis failed
    if info.get("Status", "").lower().startswith("failed"):
        return {"label": "Analysis failed", "level": "failed"}

    # AI verdict (if enabled)
    verdict = str(ai.get("verdict", "")).upper()
    if verdict == "MALICIOUS":
        return {"label": "Phishing Email Detected", "level": "error"}
    elif verdict == "SUSPICIOUS":
        return {"label": "Suspicious Email", "level": "warning"}
    elif verdict == "SAFE":
        return {"label": "Legitimate Email", "level": "success"}

    # Rule-based fallback
    if total_suspicious >= 3:
        return {"label": "Phishing Email Detected", "level": "error"}
    elif total_suspicious in [1, 2]:
        return {"label": "Suspicious Email", "level": "warning"}
    else:
        return {"label": "Legitimate Email", "level": "success"}


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------

@app.get("/api/config")
def get_config():
    """Return feature flags so the frontend can show toggle states."""
    return jsonify({
        "vt_configured": bool(CONFIG.get("VIRUSTOTAL_API_KEY")),
        "ocr_enabled": bool(CONFIG.get("OCR_ENABLED")),
        "ai_configured": bool(CONFIG.get("AI_API_KEY")),
    })


@app.post("/api/analyze")
def analyze():
    """
    Accept an email for analysis.

    The request must be multipart/form-data with either:
      - 'file'      : an uploaded .eml / .msg file
      - 'raw_email' : plain-text body of a raw email

    Optional form field:
      - 'use_ai'    : "true" / "false"  (default: "false")
    """
    use_ai_str = request.form.get("use_ai", "false").lower()
    use_ai = use_ai_str == "true"

    tmp_path = None
    try:
        # --- determine source ---
        if "file" in request.files and request.files["file"].filename:
            uploaded = request.files["file"]
            suffix = Path(uploaded.filename).suffix or ".eml"
            with tempfile.NamedTemporaryFile(delete=False, suffix=suffix) as tmp:
                uploaded.save(tmp)
                tmp_path = tmp.name

        elif request.form.get("raw_email", "").strip():
            raw = request.form["raw_email"]
            with tempfile.NamedTemporaryFile(
                delete=False, suffix=".eml", mode="w", encoding="utf-8"
            ) as tmp:
                tmp.write(raw)
                tmp_path = tmp.name

        else:
            return jsonify({"error": "No email provided. Upload a file or paste raw email text."}), 400

        # --- run analysis ---
        try:
            loop = asyncio.get_event_loop()
            if loop.is_running():
                import concurrent.futures
                with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
                    future = pool.submit(asyncio.run, run_full_email_analysis(tmp_path, use_ai))
                    results = future.result()
            else:
                results = asyncio.run(run_full_email_analysis(tmp_path, use_ai))
        except RuntimeError:
            results = asyncio.run(run_full_email_analysis(tmp_path, use_ai))

        # --- attach derived severity ---
        results["_severity"] = _severity_badge(results)

        return Response(
            json.dumps(results, ensure_ascii=False, default=str),
            mimetype="application/json",
        )

    except Exception as exc:
        return jsonify({"error": str(exc)}), 500

    finally:
        if tmp_path and os.path.exists(tmp_path):
            os.unlink(tmp_path)


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 8000))
    app.run(host="0.0.0.0", port=port, debug=True)
