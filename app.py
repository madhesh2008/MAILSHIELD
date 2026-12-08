"""MAILSHIELD — Intelligent Phishing Email Detection System.

Main Streamlit entry point with Midnight Navy instrument-cluster UI.
"""

from pathlib import Path
import streamlit as st
from config import APP_TAGLINE, APP_TITLE

ASSETS_DIR = Path(__file__).resolve().parent / "assets"


def apply_custom_theme() -> None:
    """Apply Midnight Navy, Graphite & Electric Blue instrument-cluster styling."""
    st.markdown(
        """
        <style>
        @import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600&family=JetBrains+Mono:wght@400;500;600&family=Space+Grotesk:wght@600;700&display=swap');

        html, body, [class*="css"] {
            font-family: 'Inter', -apple-system, BlinkMacSystemFont, sans-serif;
            color: #F8FAFC;
        }
        h1, h2, h3, .stMetric label {
            font-family: 'Space Grotesk', sans-serif !important;
            letter-spacing: -0.01em;
        }
        code, pre, .stCode {
            font-family: 'JetBrains Mono', monospace !important;
        }
        .stApp {
            background-color: #0B1120;
        }
        [data-testid="stSidebar"] {
            background-color: #111827;
            border-right: 1px solid #1E293B;
        }
        [data-testid="stMetric"] {
            background-color: #111827;
            border: 1px solid #1E293B;
            border-radius: 8px;
            padding: 0.85rem 1rem;
        }
        [data-testid="stMetricValue"] {
            color: #38BDF8 !important;
            font-family: 'JetBrains Mono', monospace !important;
        }
        .stButton > button[kind="primary"] {
            background-color: #2563EB;
            color: #F8FAFC;
            border: none;
            font-weight: 600;
            border-radius: 6px;
        }
        .stButton > button[kind="primary"]:hover {
            background-color: #1D4ED8;
            color: #F8FAFC;
        }
        </style>
        """,
        unsafe_allow_html=True,
    )


def main() -> None:
    """Configure page, brand logo, theme, and multi-page navigation."""
    favicon_path = ASSETS_DIR / "favicon.svg"
    logo_path = ASSETS_DIR / "logo-dark.svg"

    st.set_page_config(
        page_title=APP_TITLE,
        page_icon=str(favicon_path) if favicon_path.exists() else None,
        layout="wide",
        initial_sidebar_state="expanded",
    )
    apply_custom_theme()

    if logo_path.exists():
        st.logo(str(logo_path))

    with st.sidebar:
        st.caption(APP_TAGLINE)
        st.divider()

    pages = [
        st.Page("pages/dashboard.py", title="Dashboard", default=True),
        st.Page("pages/email_analyzer.py", title="Email Analyzer"),
        st.Page("pages/model_performance.py", title="Model Performance"),
        st.Page("pages/dataset_insights.py", title="Dataset Insights"),
        st.Page("pages/analysis_history.py", title="Analysis History"),
    ]
    pg = st.navigation(pages)
    pg.run()


if __name__ == "__main__":
    main()
