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

# Optional LLM (OpenAI-compatible). Used only for paid/official LLM reviews.
LLM_API_BASE = os.environ.get("LLM_API_BASE", "https://api.openai.com/v1")
LLM_API_KEY = os.environ.get("LLM_API_KEY", "")
LLM_MODEL = os.environ.get("LLM_MODEL", "gpt-4o-mini")

# Cost estimation (USD). Defaults are rough and should be set to your real model pricing.
# Example: gpt-4o-mini input $0.15 / 1M, output $0.60 / 1M.
LLM_INPUT_COST_PER_1M = float(os.environ.get("LLM_INPUT_COST_PER_1M", "0.15"))
LLM_OUTPUT_COST_PER_1M = float(os.environ.get("LLM_OUTPUT_COST_PER_1M", "0.60"))
LLM_ESTIMATED_OUTPUT_TOKENS = int(os.environ.get("LLM_ESTIMATED_OUTPUT_TOKENS", "1200"))
LLM_SERVICE_MARKUP_PERCENT = float(os.environ.get("LLM_SERVICE_MARKUP_PERCENT", "30"))  # service margin
LLM_MIN_CHARGE_USD = float(os.environ.get("LLM_MIN_CHARGE_USD", "0.99"))

# Gating for LLM reviews (so the owner can run it as a paid service).
# If ALLOW_UNPAID_LLM_REVIEWS=true, anyone can run LLM review (owner pays API cost).
# Otherwise a request must include a billing_token matching BILLING_ACCESS_TOKEN.
ALLOW_UNPAID_LLM_REVIEWS = os.environ.get("ALLOW_UNPAID_LLM_REVIEWS", "false").lower() == "true"
BILLING_ACCESS_TOKEN = os.environ.get("BILLING_ACCESS_TOKEN", "")

APP_BASE_URL = os.environ.get("APP_BASE_URL", "http://localhost:8000").rstrip("/")

for p in (DATA_DIR, SEALS_DIR, REPORTS_DIR):
    p.mkdir(parents=True, exist_ok=True)
