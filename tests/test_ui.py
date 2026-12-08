"""Smoke tests for Streamlit UI pages and empty-state rendering."""

from pathlib import Path
from streamlit.testing.v1 import AppTest

ROOT_DIR = Path(__file__).resolve().parent.parent


def test_dashboard_empty_state() -> None:
    at = AppTest.from_file(str(ROOT_DIR / "pages" / "dashboard.py"))
    at.run(timeout=15)
    assert not at.exception


def test_model_performance_empty_state() -> None:
    at = AppTest.from_file(str(ROOT_DIR / "pages" / "model_performance.py"))
    at.run(timeout=15)
    assert not at.exception
    assert len(at.metric) >= 4 or len(at.warning) >= 1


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
