"""Local, privacy-preserving analysis history service for MAILSHIELD."""

from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Any
import uuid

from config import BASE_DIR

DEFAULT_HISTORY_PATH: Path = BASE_DIR / "analysis_history.json"
DEFAULT_MAX_RECORDS: int = 200


class HistoryService:
    """Manages local analysis history without storing full email bodies."""

    def __init__(
        self,
        history_path: Path | str = DEFAULT_HISTORY_PATH,
        max_records: int = DEFAULT_MAX_RECORDS,
    ) -> None:
        self.history_path = Path(history_path)
        self.max_records = max_records

    def _load_raw(self) -> list[dict[str, Any]]:
        if not self.history_path.exists():
            return []
        try:
            content = self.history_path.read_text(encoding="utf-8")
            data = json.loads(content)
            if not isinstance(data, list):
                return []
            return [item for item in data if isinstance(item, dict)]
        except (json.JSONDecodeError, OSError):
            return []

    def _save_raw(self, records: list[dict[str, Any]]) -> None:
        self.history_path.parent.mkdir(parents=True, exist_ok=True)
        trimmed = records[: self.max_records]
        self.history_path.write_text(json.dumps(trimmed, indent=2), encoding="utf-8")

    def add_record(
        self,
        predicted_label: str | None,
        confidence: float | None,
        model_name: str,
        subject: str = "",
        sender: str = "",
        url_count: int = 0,
        suspicious_indicator_total: int = 0,
    ) -> dict[str, Any]:
        """Append a privacy-safe summary record to local history."""
        records = self._load_raw()
        subject_preview = (subject or "").strip()[:80]
        sender_domain = sender.split("@")[-1].strip("> ") if "@" in (sender or "") else ""

        entry: dict[str, Any] = {
            "analysis_id": str(uuid.uuid4())[:12],
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
            "predicted_label": predicted_label or "unavailable",
            "confidence": confidence,
            "model_name": model_name,
            "subject_preview": subject_preview,
            "sender_domain": sender_domain,
            "url_count": int(url_count),
            "suspicious_indicator_total": int(suspicious_indicator_total),
        }
        records.insert(0, entry)
        self._save_raw(records)
        return entry

    def get_records(
        self,
        label_filter: str | None = None,
        search_query: str = "",
    ) -> list[dict[str, Any]]:
        """Retrieve history records with optional label and text filtering."""
        records = self._load_raw()
        if label_filter and label_filter.lower() != "all":
            records = [
                r for r in records
                if str(r.get("predicted_label", "")).lower() == label_filter.lower()
            ]
        if search_query.strip():
            q = search_query.strip().lower()
            records = [
                r for r in records
                if q in str(r.get("analysis_id", "")).lower()
                or q in str(r.get("subject_preview", "")).lower()
                or q in str(r.get("sender_domain", "")).lower()
                or q in str(r.get("model_name", "")).lower()
            ]
        return records

    def delete_record(self, analysis_id: str) -> bool:
        """Delete a single record by its analysis_id."""
        records = self._load_raw()
        filtered = [r for r in records if r.get("analysis_id") != analysis_id]
        if len(filtered) == len(records):
            return False
        self._save_raw(filtered)
        return True

    def clear_history(self) -> None:
        """Remove all stored history records."""
        self._save_raw([])
