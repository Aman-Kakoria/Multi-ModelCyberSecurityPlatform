import asyncio
import json
import shutil
import tempfile
from pathlib import Path

import streamlit as st

from config.config import CONFIG
from main import run_full_email_analysis


# ---------------- FILE HANDLING ----------------

def _write_uploaded_file(uploaded_file) -> str:
    suffix = Path(uploaded_file.name).suffix or ".eml"
    with tempfile.NamedTemporaryFile(delete=False, suffix=suffix) as temp_file:
        temp_file.write(uploaded_file.getbuffer())
        return temp_file.name


def _write_pasted_email(raw_email: str) -> str:
    with tempfile.NamedTemporaryFile(delete=False, suffix=".eml", mode="w", encoding="utf-8") as temp_file:
        temp_file.write(raw_email)
        return temp_file.name


def _run_analysis(file_path: str, use_ai: bool) -> dict:
    return asyncio.run(run_full_email_analysis(file_path, use_ai))


# ---------------- 🔥 UPDATED SEVERITY LOGIC ----------------

def _severity_badge(results: dict) -> tuple[str, str]:
    info = results.get("Information", {})
    ai = results.get("Analysis", {}).get("AI_Analysis", {})
    headers = results.get("Analysis", {}).get("Headers", {})
    body = results.get("Analysis", {}).get("Body", {})
    attachments = results.get("Analysis", {}).get("Attachments", {})

    suspicious_headers = headers.get("Suspicious_Headers", [])
    suspicious_body = body.get("Suspicious_Elements", [])
    suspicious_attachments = attachments.get("Suspicious_Indicators", [])

    total_suspicious = (
        len(suspicious_headers)
        + len(suspicious_body)
        + len(suspicious_attachments)
    )

    # ❌ Analysis failed
    if info.get("Status", "").lower().startswith("failed"):
        return "❌ Analysis failed", "error"

    # 🔥 AI verdict (if enabled)
    verdict = str(ai.get("verdict", "")).upper()
    if verdict == "MALICIOUS":
        return "🚨 Phishing Email Detected", "error"
    elif verdict == "SUSPICIOUS":
        return "⚠️ Suspicious Email", "warning"
    elif verdict == "SAFE":
        return "✅ Legitimate Email", "success"

    # 🔥 Rule-based fallback
    if total_suspicious >= 3:
        return "🚨 Phishing Email Detected", "error"
    elif total_suspicious in [1, 2]:
        return "⚠️ Suspicious Email", "warning"
    else:
        return "✅ Legitimate Email", "success"


# ---------------- UI ----------------

st.set_page_config(
    page_title="Email Phishing Detector",
    layout="wide",
)

st.title("Email Phishing Detector")
st.caption("Upload an email file or paste raw email content to analyze phishing risk.")


# ---------------- SIDEBAR ----------------

with st.sidebar:
    st.header("Options")
    use_ai = st.checkbox(
        "Enable AI analysis",
        value=False,
        help="5de8da179c240cd87884a352449a49bdf3f772738d3903afd21d2cc4636e392a",
    )
    st.checkbox(
        "VirusTotal configured",
        value=bool(CONFIG.get("VIRUSTOTAL_API_KEY")),
        disabled=True,
    )
    st.checkbox(
        "OCR enabled",
        value=bool(CONFIG.get("OCR_ENABLED")),
        disabled=True,
    )


# ---------------- INPUT ----------------

tab_upload, tab_paste = st.tabs(["Upload Email", "Paste Raw Email"])

file_path = None

with tab_upload:
    uploaded_file = st.file_uploader("Choose an .eml or .msg file", type=["eml", "msg"])
    if uploaded_file:
        st.success(f"Selected file: {uploaded_file.name}")
        file_path = _write_uploaded_file(uploaded_file)

with tab_paste:
    raw_email = st.text_area(
        "Paste raw email content",
        height=280,
    )
    if raw_email.strip():
        file_path = _write_pasted_email(raw_email)


# ---------------- RUN ----------------

run_clicked = st.button("Analyze Email", type="primary", use_container_width=True)

if run_clicked:
    if not file_path:
        st.error("Please upload or paste an email first.")
    else:
        with st.spinner("Analyzing email..."):
            try:
                results = _run_analysis(file_path, use_ai)
            except Exception as exc:
                st.exception(exc)
            else:
                status_text, status_kind = _severity_badge(results)

                # 🔥 TOP STATUS
                getattr(st, status_kind)(status_text)

                # 🔥 FINAL VERDICT
                st.subheader("Final Verdict")

                if status_kind == "success":
                    st.success("✅ This email appears to be LEGITIMATE")
                elif status_kind == "warning":
                    st.warning("⚠️ This email is SUSPICIOUS. Please review carefully.")
                else:
                    st.error("🚨 This is likely a PHISHING email!")

                # ---------------- DETAILS ----------------

                info = results.get("Information", {})
                analysis = results.get("Analysis", {})
                headers = analysis.get("Headers", {})
                body = analysis.get("Body", {})
                attachments = analysis.get("Attachments", {})

                col1, col2, col3, col4 = st.columns(4)
                col1.metric("Status", info.get("Status", "N/A"))
                col2.metric("Duration", f"{info.get('DurationSeconds', 'N/A')} sec")
                col3.metric("Links Found", len(body.get("Links", [])))
                col4.metric("Attachments", len(attachments.get("Data", {})))

                # ---------------- SUMMARY ----------------

                st.subheader("Quick Summary")
                st.write(f"Filename: `{info.get('Filename', 'N/A')}`")
                st.write(f"AI Enabled: `{info.get('AI_Enabled', False)}`")
                st.write(f"VirusTotal Enabled: `{info.get('VT_Enabled', False)}`")

                # ---------------- SUSPICIOUS ELEMENTS ----------------

                suspicious_headers = headers.get("Suspicious_Headers", [])
                suspicious_body = body.get("Suspicious_Elements", [])
                suspicious_attachments = attachments.get("Suspicious_Indicators", [])

                if suspicious_headers:
                    st.subheader("Suspicious Headers")
                    for item in suspicious_headers:
                        st.warning(item)

                if suspicious_body:
                    st.subheader("Suspicious Body Elements")
                    for item in suspicious_body:
                        st.warning(item)

                if suspicious_attachments:
                    st.subheader("Suspicious Attachments")
                    for item in suspicious_attachments:
                        st.warning(item)

                # ---------------- LINKS ----------------

                if body.get("Links"):
                    st.subheader("Extracted Links")
                    for link in body["Links"]:
                        st.code(link)

                # ---------------- JSON ----------------

                with st.expander("Full JSON Results"):
                    st.json(results)

                st.download_button(
                    "Download JSON Report",
                    data=json.dumps(results, indent=2, ensure_ascii=False, default=str),
                    file_name="analysis_report.json",
                    mime="application/json",
                )