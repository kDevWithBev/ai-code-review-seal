import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
DB_PATH = DATA_DIR / "app.db"
SEALS_DIR = DATA_DIR / "seals"
REPORTS_DIR = DATA_DIR / "reports"

# Secrets / config
SECRET_KEY = os.environ.get("SEAL_SECRET_KEY", "dev-insecure-change-me")
GITHUB_TOKEN = os.environ.get("GITHUB_TOKEN", "")

# LLM (OpenAI-compatible). Set these to your Flovia/OpenAI-compatible endpoint.
# Flovia-friendly aliases are supported (FLOVIA_*).
LLM_API_BASE = os.environ.get("LLM_API_BASE") or os.environ.get("FLOVIA_API_BASE") or "https://api.openai.com/v1"
LLM_API_KEY = os.environ.get("LLM_API_KEY") or os.environ.get("FLOVIA_API_KEY") or ""
_default_model = "gpt-6-luna" if (os.environ.get("FLOVIA_API_KEY") or "api.flovia.dev" in (os.environ.get("FLOVIA_API_BASE") or os.environ.get("LLM_API_BASE") or "").lower()) else "gpt-4o-mini"
LLM_MODEL = os.environ.get("LLM_MODEL") or os.environ.get("FLOVIA_MODEL") or _default_model

# Cost estimation (USD). Defaults are rough and should be set to real pricing.
LLM_INPUT_COST_PER_1M = float(os.environ.get("LLM_INPUT_COST_PER_1M", "0.15"))
LLM_OUTPUT_COST_PER_1M = float(os.environ.get("LLM_OUTPUT_COST_PER_1M", "0.60"))
LLM_ESTIMATED_OUTPUT_TOKENS = int(os.environ.get("LLM_ESTIMATED_OUTPUT_TOKENS", "1200"))
LLM_SERVICE_MARKUP_PERCENT = float(os.environ.get("LLM_SERVICE_MARKUP_PERCENT", "30"))
LLM_MIN_CHARGE_USD = float(os.environ.get("LLM_MIN_CHARGE_USD", "0.99"))
# Paid bundle includes the initial LLM review + this many re-reviews after fixes.
LLM_BUNDLE_REVIEWS = int(os.environ.get("LLM_BUNDLE_REVIEWS", "3"))  # 1 initial + 2 fixes

# ETH payment config (EVM). Defaults set for Base (L2) for low fees.
PAYMENT_RECEIVER_ADDRESS = os.environ.get("PAYMENT_RECEIVER_ADDRESS", "")  # 0x...
ETH_RPC_URL = os.environ.get("ETH_RPC_URL", "https://mainnet.base.org")  # Base mainnet RPC; replace with your own for reliability
ETH_CHAIN_ID = int(os.environ.get("ETH_CHAIN_ID", "8453"))  # 8453 = Base mainnet
ETH_CHAIN_NAME = os.environ.get("ETH_CHAIN_NAME", "Base")
ETHERSCAN_TX_BASE = os.environ.get("ETHERSCAN_TX_BASE", "https://basescan.org/tx/")
# Fees (USD)
SERVICE_FEE_USD = float(os.environ.get("SERVICE_FEE_USD", "10.00"))  # flat fee for providing the review service
PAYMENT_FLAT_FEE_USD = float(os.environ.get("PAYMENT_FLAT_FEE_USD", "0.25"))  # covers gas/ops variance
PAYMENT_FEE_PERCENT = float(os.environ.get("PAYMENT_FEE_PERCENT", "2"))
# How long a quoted ETH amount is valid
QUOTE_TTL_SECONDS = int(os.environ.get("QUOTE_TTL_SECONDS", "900"))  # 15 min

# Owner/testing bypass for LLM runs (optional). For real paid mode keep these off.
BILLING_ACCESS_TOKEN = os.environ.get("BILLING_ACCESS_TOKEN", "")
ALLOW_UNPAID_LLM_REVIEWS = os.environ.get("ALLOW_UNPAID_LLM_REVIEWS", "false").lower() == "true"

APP_BASE_URL = os.environ.get("APP_BASE_URL", "http://localhost:8000").rstrip("/")

for p in (DATA_DIR, SEALS_DIR, REPORTS_DIR):
    p.mkdir(parents=True, exist_ok=True)
