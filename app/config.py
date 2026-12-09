import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
DB_PATH = DATA_DIR / "app.db"
SEALS_DIR = DATA_DIR / "seals"
REPORTS_DIR = DATA_DIR / "reports"

# Secrets / config
# SECRET_KEY signs seals. In production set a strong random value.
SECRET_KEY = os.environ.get("SEAL_SECRET_KEY", "dev-insecure-change-me")
GITHUB_TOKEN = os.environ.get("GITHUB_TOKEN", "")
# Optional LLM (OpenAI-compatible). If unset, heuristic reviewer is used.
LLM_API_BASE = os.environ.get("LLM_API_BASE", "https://api.openai.com/v1")
LLM_API_KEY = os.environ.get("LLM_API_KEY", "")
LLM_MODEL = os.environ.get("LLM_MODEL", "gpt-4o-mini")

APP_BASE_URL = os.environ.get("APP_BASE_URL", "http://localhost:8000").rstrip("/")

for p in (DATA_DIR, SEALS_DIR, REPORTS_DIR):
    p.mkdir(parents=True, exist_ok=True)
