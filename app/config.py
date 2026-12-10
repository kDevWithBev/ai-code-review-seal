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

# LLM providers
# Supported: flovia (Responses API) and openrouter/openai-compatible (chat completions).
FLOVIA_API_KEY = os.environ.get("FLOVIA_API_KEY") or os.environ.get("LLM_API_KEY") or ""
FLOVIA_API_BASE = (os.environ.get("FLOVIA_API_BASE") or os.environ.get("LLM_API_BASE") or "https://api.flovia.dev").rstrip("/")
FLOVIA_MODEL = os.environ.get("FLOVIA_MODEL") or os.environ.get("LLM_MODEL") or "gpt-6-luna"

OPENROUTER_API_KEY = os.environ.get("OPENROUTER_API_KEY") or ""
OPENROUTER_API_BASE = os.environ.get("OPENROUTER_API_BASE", "https://openrouter.ai/api/v1").rstrip("/")
OPENROUTER_MODEL = os.environ.get("OPENROUTER_MODEL", "openai/gpt-4o-mini")
OPENROUTER_SITE_URL = os.environ.get("OPENROUTER_SITE_URL", os.environ.get("APP_BASE_URL_PUBLIC", ""))
OPENROUTER_APP_NAME = os.environ.get("OPENROUTER_APP_NAME", "vibecodechkr")

# Primary/fallback provider selection. Values: flovia, openrouter
_env_provider = (os.environ.get("LLM_PROVIDER") or "").lower().strip()
if _env_provider in ("flovia", "openrouter"):
    LLM_PROVIDER = _env_provider
elif OPENROUTER_API_KEY and not FLOVIA_API_KEY:
    LLM_PROVIDER = "openrouter"
else:
    LLM_PROVIDER = "flovia"
LLM_FALLBACK_PROVIDER = (os.environ.get("LLM_FALLBACK_PROVIDER") or "").lower().strip()
if LLM_FALLBACK_PROVIDER == LLM_PROVIDER:
    LLM_FALLBACK_PROVIDER = ""

# Backward-compatible active values (primary provider)
def _provider_config(name: str):
    if name == "openrouter":
        return {
            "provider": "openrouter",
            "api_key": OPENROUTER_API_KEY,
            "api_base": OPENROUTER_API_BASE,
            "model": OPENROUTER_MODEL,
        }
    return {
        "provider": "flovia",
        "api_key": FLOVIA_API_KEY,
        "api_base": FLOVIA_API_BASE,
        "model": FLOVIA_MODEL,
    }

LLM_PRIMARY = _provider_config(LLM_PROVIDER)
LLM_FALLBACK = _provider_config(LLM_FALLBACK_PROVIDER) if LLM_FALLBACK_PROVIDER in ("flovia", "openrouter") else None

LLM_API_BASE = LLM_PRIMARY["api_base"]
LLM_API_KEY = LLM_PRIMARY["api_key"]
LLM_MODEL = LLM_PRIMARY["model"]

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
