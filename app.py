"""MAILSHIELD — Intelligent Phishing Email Detection System.

Main Streamlit entry point with custom cybersecurity theme and navigation.
"""

import streamlit as st
from config import APP_NAME, APP_TAGLINE, APP_TITLE


def apply_custom_theme() -> None:
    """Apply Midnight Navy & Electric Blue cybersecurity styling."""
    st.markdown(
        """
        <style>
        .stApp {
            background-color: #0B1120;
            color: #F8FAFC;
        }
        [data-testid="stSidebar"] {
            background-color: #111827;
            border-right: 1px solid #1E293B;
        }
        .ms-card {
            background-color: #111827;
            border: 1px solid #1E293B;
            border-radius: 10px;
            padding: 1.1rem 1.25rem;
            margin-bottom: 1rem;
        }
        .ms-badge-warn {
            display: inline-block;
            padding: 0.2rem 0.65rem;
            border-radius: 999px;
            font-size: 0.78rem;
            font-weight: 600;
            background-color: rgba(245, 158, 11, 0.15);
            color: #FBBF24;
            border: 1px solid rgba(245, 158, 11, 0.35);
        }
        .ms-badge-ok {
            display: inline-block;
            padding: 0.2rem 0.65rem;
            border-radius: 999px;
            font-size: 0.78rem;
            font-weight: 600;
            background-color: rgba(6, 182, 212, 0.15);
            color: #22D3EE;
            border: 1px solid rgba(6, 182, 212, 0.35);
        }
        .ms-badge-danger {
            display: inline-block;
            padding: 0.2rem 0.65rem;
            border-radius: 999px;
            font-size: 0.78rem;
            font-weight: 600;
            background-color: rgba(239, 68, 68, 0.15);
            color: #F87171;
            border: 1px solid rgba(239, 68, 68, 0.35);
        }
        .ms-muted {
            color: #94A3B8;
            font-size: 0.9rem;
        }
        </style>
        """,
        unsafe_allow_html=True,
    )


def main() -> None:
    """Configure page, theme, and multi-page navigation."""
    st.set_page_config(
        page_title=APP_TITLE,
        layout="wide",
        initial_sidebar_state="expanded",
    )
    apply_custom_theme()

    with st.sidebar:
        st.markdown(f"### {APP_NAME}")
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
