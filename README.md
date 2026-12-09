# vibecodechkr

vibecodechkr is an **independent third-party code verifier** for GitHub repositories. It gives users an outside review that checks code for typical security issues, generates a Markdown report with recommended actions, supports resubmitting amended code, and issues a **verifiable official seal** only when a passing paid LLM review is completed.

## What it does

- **Independent third-party review:** vibecodechkr acts as an outside source that reviews your GitHub repo/PR diff for typical security issues (secrets, injection risks, auth issues, unsafe patterns, misconfigurations, etc.) and gives clear recommended actions.
- **Free scan (no LLM / no API inference cost):** heuristic security/quality scan of a GitHub repo or PR diff. Produces a report + recommended actions. **No official seal.**
- **Paid LLM review (ETH):** heuristic scan + LLM-assisted review (OpenAI-compatible API, including Flovia-compatible config). Requires a verified ETH payment quote. **Official seal is issued only when a paid LLM review passes.**
- **Cost estimate:** estimates LLM cost before running. Default bundle covers **3 LLM reviews** (1 initial + 2 re-reviews after fixes).
- **Resubmit:** rerun review on the latest commit/ref (paid bundle can be reused for reruns).
- **Verifiable seal:** signed token/record stored by the app; verification is done against the app registry so users can confirm an outside review passed for that exact commit (copying the image alone is not proof).

## Important limitations

- Automated review only. **No guarantees.** A passing seal is not a security guarantee and does not mean code is free of all vulnerabilities.
- The review checks for **typical security issues**; it is not a full manual audit or penetration test.
- The app does not intentionally store or copy your full source code. It stores review metadata/results (repo, ref/commit, findings, report, seal records).
- For paid LLM reviews, code/diff snippets may be sent to the configured model provider. Provider data handling depends on the provider. Use private/trusted providers when possible.

## Run locally

```bash
cd ai-code-review
uv venv
uv pip install -r requirements.txt
SEAL_SECRET_KEY='change-me-long-random' uv run uvicorn app.main:app --reload --host 0.0.0.0 --port 8000
```

Open http://localhost:8000

## Environment variables

### Core
- `SEAL_SECRET_KEY` (required): secret used to sign seal tokens. Keep stable.
- `APP_BASE_URL` (required for deploy): public base URL, e.g. `https://your-app.onrender.com`
- `GITHUB_TOKEN` (optional): improves GitHub API rate limits / private repo access.

### LLM (paid LLM review)
The app calls an OpenAI-compatible `POST /chat/completions` endpoint.

- `FLOVIA_API_KEY` or `LLM_API_KEY`: API key
- `FLOVIA_API_BASE` or `LLM_API_BASE`: base URL (default `https://api.openai.com/v1`)
- `FLOVIA_MODEL` or `LLM_MODEL`: model name (default `gpt-4o-mini`)

Cost/quote tuning:
- `LLM_INPUT_COST_PER_1M` (default `0.15`)
- `LLM_OUTPUT_COST_PER_1M` (default `0.60`)
- `LLM_ESTIMATED_OUTPUT_TOKENS` (default `1200`)
- `LLM_SERVICE_MARKUP_PERCENT` (default `30`)
- `LLM_MIN_CHARGE_USD` (default `0.99`)
- `LLM_BUNDLE_REVIEWS` (default `3`, includes 1 initial + 2 re-reviews)

### ETH payments (EVM, default Base)
- `PAYMENT_RECEIVER_ADDRESS`: your EVM wallet address (e.g. `0x...`)
- `ETH_RPC_URL` (default `https://mainnet.base.org`): RPC used to verify txs (use your own provider for reliability)
- `ETH_CHAIN_ID` (default `8453`, Base mainnet)
- `ETH_CHAIN_NAME` (default `Base`)
- `ETHERSCAN_TX_BASE` (default `https://basescan.org/tx/`)
- `SERVICE_FEE_USD` (default `10.00`) flat fee for providing the review service
- `PAYMENT_FLAT_FEE_USD` (default `0.25`) network/ops variance fee
- `PAYMENT_FEE_PERCENT` (default `2`) percent fee
- `QUOTE_TTL_SECONDS` (default `900`)

### Owner/testing bypass (optional)
- `BILLING_ACCESS_TOKEN`: if set, allows token-based LLM runs (owner/testing bypass)
- `ALLOW_UNPAID_LLM_REVIEWS=true`: disables payment/token gate for LLM runs (**testing only**)

## How to input your Flovia API

1. In Flovia Console, create an API key (starts with `flv_...`). Docs: https://docs.flovia.dev/access/
2. In Render (or your host) set env vars:
   - `FLOVIA_API_KEY=flv_...`
   - `FLOVIA_API_BASE=https://api.flovia.dev`
   - `FLOVIA_MODEL=gpt-6-luna` (or another model available to your account)
3. Redeploy. The app will use Flovia for **Paid LLM review** runs.

Notes:
- The app auto-detects Flovia and calls `POST https://api.flovia.dev/openai/v1/responses` (Flovia OpenAI generation endpoint) with the required `Flovia-Operation-Id` header.
- To list models available to your key:

```bash
curl -sS https://api.flovia.dev/openai/v1/models   -H "Authorization: Bearer $FLOVIA_API_KEY"
```

## ETH payments (recommended: Base)

The app is configured for **Base (ETH on L2)** by default to keep gas fees low. For Base:
- `PAYMENT_RECEIVER_ADDRESS=0x3b8a81fc38ecc1585996ef062c5984555fed930d` (or your own)
- `ETH_CHAIN_ID=8453`
- `ETH_RPC_URL=https://mainnet.base.org` (or your own RPC)
- `ETH_CHAIN_NAME=Base`

Users connect an EVM wallet, the app quotes an exact ETH amount (USD estimate + fees), the wallet sends ETH to the receiver, the server verifies the tx on-chain, then the paid LLM review runs.

## Deploy (Render)

This repo includes `render.yaml`. On Render:
1. Create a new Blueprint/Web Service from the repo.
2. Set env vars (at minimum `SEAL_SECRET_KEY`, `APP_BASE_URL`).
3. For paid LLM reviews, set Flovia + payment env vars.
4. Deploy.

**Note:** Render free tier disk is ephemeral; SQLite data (reviews/seals/quotes) can be lost on restart/redeploy. For real paid/verifiable operation, use persistent storage (managed Postgres or persistent disk).

## API/endpoints (main)

- `GET /` UI
- `POST /estimate` estimate LLM bundle cost
- `POST /quote` create ETH payment quote
- `POST /pay/confirm` confirm tx and mark quote paid
- `POST /review` create review (`mode=free|llm`)
- `POST /reviews/{id}/rerun` rerun review
- `GET /reviews/{id}` review detail
- `GET /reviews/{id}/report.md` report download
- `GET /verify/{seal_id}` verify seal page
- `GET /api/verify/{seal_id}` verify seal API
