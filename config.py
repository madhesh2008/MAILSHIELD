"""Centralized configuration for MAILSHIELD."""

from pathlib import Path
import os
from dotenv import load_dotenv

load_dotenv()

# Base paths
BASE_DIR: Path = Path(__file__).resolve().parent
DATA_DIR: Path = BASE_DIR / "data"
RAW_DATA_DIR: Path = DATA_DIR / "raw"
PROCESSED_DATA_DIR: Path = DATA_DIR / "processed"
MODELS_DIR: Path = BASE_DIR / "models"
DOCS_DIR: Path = BASE_DIR / "docs"

# Reproducibility
RANDOM_SEED: int = int(os.getenv("MAILSHIELD_RANDOM_SEED", "42"))

# Security & upload constraints
MAX_UPLOAD_SIZE_MB: int = int(os.getenv("MAILSHIELD_MAX_UPLOAD_MB", "5"))
MAX_UPLOAD_SIZE_BYTES: int = MAX_UPLOAD_SIZE_MB * 1024 * 1024
ALLOWED_EMAIL_EXTENSIONS: tuple[str, ...] = (".txt", ".eml")

# Application metadata
APP_NAME: str = "MAILSHIELD"
APP_TAGLINE: str = "Detect. Analyze. Protect."
APP_TITLE: str = "MAILSHIELD — Intelligent Phishing Email Detection System"
