"""Smoke tests for Streamlit UI pages and empty-state rendering."""

from pathlib import Path
from streamlit.testing.v1 import AppTest

from src.ui.components import map_analysis_to_gauge_state, render_threat_tachometer_svg

ROOT_DIR = Path(__file__).resolve().parent.parent


def test_dashboard_empty_state() -> None:
    at = AppTest.from_file(str(ROOT_DIR / "pages" / "dashboard.py"))
    at.run(timeout=15)
    assert not at.exception


def test_model_performance_empty_state() -> None:
    at = AppTest.from_file(str(ROOT_DIR / "pages" / "model_performance.py"))
    at.run(timeout=15)
    assert not at.exception
    assert len(at.markdown) >= 8 or len(at.warning) >= 1


def test_dataset_insights_empty_state() -> None:
    at = AppTest.from_file(str(ROOT_DIR / "pages" / "dataset_insights.py"))
    at.run(timeout=15)
    assert not at.exception
    assert len(at.info) >= 1 or len(at.warning) >= 1


def test_email_analyzer_renders() -> None:
    at = AppTest.from_file(str(ROOT_DIR / "pages" / "email_analyzer.py"))
    at.run(timeout=15)
    assert not at.exception


def test_analysis_history_renders() -> None:
    at = AppTest.from_file(str(ROOT_DIR / "pages" / "analysis_history.py"))
    at.run(timeout=15)
    assert not at.exception


def test_threat_tachometer_state_mapping() -> None:
    assert map_analysis_to_gauge_state({"analysis_status": "model_unavailable"})["state"] == "UNAVAILABLE"
    assert map_analysis_to_gauge_state(
        {"analysis_status": "success", "predicted_label": "phishing"}
    )["state"] == "DANGER"
    assert map_analysis_to_gauge_state(
        {
            "analysis_status": "success",
            "predicted_label": "legitimate",
            "suspicious_indicators": {"suspicious_indicator_total": 2},
        }
    )["state"] == "CAUTION"
    clear_state = map_analysis_to_gauge_state(
        {
            "analysis_status": "success",
            "predicted_label": "legitimate",
            "suspicious_indicators": {"suspicious_indicator_total": 0},
        }
    )
    assert clear_state["state"] == "CLEAR"
    svg = render_threat_tachometer_svg(clear_state, subtitle="ML: LEGITIMATE")
    assert "<svg" in svg and "CLEAR" in svg
