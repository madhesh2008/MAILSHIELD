"""MAILSHIELD Email Analyzer page."""

import streamlit as st
import streamlit.components.v1 as components
from src.services.email_analyzer import (
    EmailAnalysisError,
    analyze_email,
    parse_uploaded_email_bytes,
)
from src.services.history import HistoryService
from src.ui.components import (
    map_analysis_to_gauge_state,
    render_threat_tachometer_svg,
)


def render_email_analyzer() -> None:
    """Render the instrument-cluster email analysis interface."""
    st.title("Email Analyzer")
    st.caption("Inspect email text, headers, URLs, and heuristic indicators safely")

    uploaded_file = st.file_uploader(
        "Upload Email File (.txt or .eml, max 5 MB)",
        type=["txt", "eml"],
    )

    default_subject = ""
    default_sender = ""
    default_body = ""
    has_attachment = False

    if uploaded_file is not None:
        try:
            parsed = parse_uploaded_email_bytes(uploaded_file.name, uploaded_file.getvalue())
            default_subject = parsed["subject"]
            default_sender = parsed["sender"]
            default_body = parsed["email_text"]
            has_attachment = parsed["has_attachment"]
        except EmailAnalysisError as exc:
            st.error(str(exc))

    with st.form("email_analyzer_form"):
        col1, col2 = st.columns(2)
        with col1:
            sender = st.text_input("Sender", value=default_sender, placeholder="sender@example.com")
        with col2:
            subject = st.text_input("Subject", value=default_subject, placeholder="Email subject")

        email_body = st.text_area(
            "Email Body (Plain text or HTML — never executed or rendered as raw HTML)",
            value=default_body,
            height=220,
            placeholder="Paste email content here...",
        )
        submitted = st.form_submit_button("Analyze Email", type="primary")

    if submitted:
        try:
            result = analyze_email(
                email_text=email_body,
                subject=subject,
                sender=sender,
                has_attachment=has_attachment,
                history_service=HistoryService(),
            )
        except EmailAnalysisError as exc:
            st.error(str(exc))
            return

        st.divider()
        st.caption(
            "1. EMAIL INGESTION  ->  2. TEXT NORMALIZATION  ->  3. FEATURE EXTRACTION  ->  "
            "4. MODEL CLASSIFICATION  ->  5. THREAT REPORT"
        )

        gauge_state = map_analysis_to_gauge_state(result)
        conf = result.get("confidence")
        conf_str = f"{conf:.1%}" if conf is not None else "N/A"
        subtitle = (
            f"ML: {str(result.get('predicted_label', 'N/A')).upper()} | Score: {conf_str}"
            if result["analysis_status"] == "success"
            else "MODEL UNAVAILABLE"
        )

        g_col, r_col = st.columns([1, 1.4])
        with g_col:
            components.html(
                render_threat_tachometer_svg(gauge_state, subtitle=subtitle),
                height=205,
            )
        with r_col:
            if result["analysis_status"] == "model_unavailable":
                st.warning(result["message"])
            else:
                label = str(result["predicted_label"]).upper()
                if label == "PHISHING":
                    st.error(f"ML Classification: **PHISHING** (Estimated score: {conf_str})")
                elif gauge_state["state"] == "CAUTION":
                    st.warning(
                        f"ML Classification: **LEGITIMATE** (Estimated score: {conf_str}) "
                        "— Heuristic indicators detected; review findings below."
                    )
                else:
                    st.success(f"ML Classification: **LEGITIMATE** (Estimated score: {conf_str})")
                st.caption(
                    f"Model: `{result['model_name']}` | Threshold: `{result['threshold']}` "
                    "(Uncalibrated model score — not a guarantee of safety.)"
                )

        c1, c2 = st.columns(2)
        with c1:
            st.subheader("Suspicious Language Indicators")
            st.json(result["suspicious_indicators"])
        with c2:
            st.subheader("Static URL Indicators")
            st.json(result["url_indicators"])

        if result.get("extracted_urls"):
            st.subheader("Extracted URLs (Passive Lexical View Only)")
            for url in result["extracted_urls"]:
                st.code(url, language=None)


render_email_analyzer()
