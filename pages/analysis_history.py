"""MAILSHIELD Analysis History — Investigation Ledger."""

import streamlit as st
from src.services.history import HistoryService
from src.ui.components import render_page_header


def render_analysis_history() -> None:
    """Display, filter, and manage local privacy-preserving analysis history."""
    st.markdown(
        render_page_header(
            "Analysis History",
            "Local privacy-preserving investigation ledger (no full email bodies stored)",
            badge_text="LOCAL LEDGER",
            badge_color="#2563EB",
        ),
        unsafe_allow_html=True,
    )

    service = HistoryService()

    col1, col2, col3 = st.columns([2, 1, 1])
    with col1:
        search_query = st.text_input("Search by ID, subject preview, domain, or model")
    with col2:
        label_filter = st.selectbox("Filter by classification", ["All", "phishing", "legitimate", "unavailable"])
    with col3:
        st.write("")
        if st.button("Clear All History"):
            service.clear_history()
            st.rerun()

    records = service.get_records(label_filter=label_filter, search_query=search_query)
    if not records:
        st.info("No matching analysis records found.")
        return

    st.dataframe(records, use_container_width=True)

    delete_id = st.text_input("Delete record by Analysis ID")
    if st.button("Delete Record") and delete_id.strip():
        if service.delete_record(delete_id.strip()):
            st.success(f"Deleted record `{delete_id.strip()}`.")
            st.rerun()
        else:
            st.error("Analysis ID not found.")


render_analysis_history()
