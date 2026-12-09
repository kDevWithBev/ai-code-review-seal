# AI Code Review (GitHub) + Verifiable Security Seal

A small web app that runs AI-assisted security code reviews on GitHub repositories/PRs, produces a Markdown report with recommended actions, supports resubmitting amended code, and issues a **verifiable security seal** when a review passes.

## What it does

- **GitHub-based reviews**: paste a GitHub repo/PR URL. The app fetches the PR diff (or latest commit files) from GitHub and scans it.
- **Actionable report**: generates a `.md` report with findings and recommended actions.
- **Resubmit amended code**: after pushing fixes to GitHub, click **Resubmit / Re-run review** to scan the latest commit and get a new report.
- **Verified seal on pass**: when the review passes (no critical/high findings, score >= 80), the app issues a signed seal.
- **Public verification**: anyone can verify a seal at `/verify/<seal_id>` or via API. The verification checks the app's signed registry record (not just the image).
- **Tamper-evident / non-copyable trust**: a copied PNG is not proof by itself. The seal is only trusted when its ID/token verifies against the app's signed record for a specific repo+commit. The embeddable badge is served live by the app.

## How the seal works

1. On a passing review, the app creates a seal payload (repo, commit SHA, score, timestamp, seal ID).
2. The payload is signed with HMAC-SHA256 using `SEAL_SECRET_KEY`.
3. The signed record is stored in SQLite. A PNG badge and a signed token are generated.
4. Verification (`/verify/<seal_id>` or `/api/verify-token`) confirms:
   - the seal exists in the registry,
   - the signature is valid,
   - the payload matches the stored record.

Because verification is tied to the app's signed registry record and the exact commit SHA, copying the image does not create a valid seal.

## Stack

- Python + FastAPI
- SQLite (local file DB)
- GitHub REST API
- Heuristic security scanner (built-in) + optional OpenAI-compatible LLM reviewer

## Setup

Requires Python 3.11+ and `uv`.

```bash
cd ai-code-review
uv sync
```

## Run

```bash
cd ai-code-review
export SEAL_SECRET_KEY="replace-with-a-long-random-secret"   # required for real use
export APP_BASE_URL="http://localhost:8000"                   # public base URL for links/QR
# optional: for private repos / higher rate limits
export GITHUB_TOKEN="ghp_..."
# optional: enable LLM-assisted review (OpenAI-compatible)
export LLM_API_KEY="..."
export LLM_API_BASE="https://api.openai.com/v1"
export LLM_MODEL="gpt-4o-mini"

uv run uvicorn app.main:app --reload --host 0.0.0.0 --port 8000
```

Open http://localhost:8000.

## API

- `POST /review` (form: `repo_url`, `pr_number?`, `ref?`) - create/run review
- `POST /reviews/{review_id}/rerun` - resubmit/re-run review
- `GET /reviews/{review_id}` - review page
- `GET /reviews/{review_id}/report.md` - download report
- `GET /seal/{seal_id}/download` - download seal PNG
- `GET /seal/{seal_id}/token` - get signed seal token
- `GET /verify/{seal_id}` - public verification page
- `GET /api/verify/{seal_id}` - verification JSON
- `POST /api/verify-token` (form: `token`) - verify signed token
- `GET /embed/{seal_id}.svg` - embeddable live-status badge

## Notes / limits

- The scanner uses GitHub-provided patches/files; very large/binary files may not include patch text and are flagged for manual review.
- Automated review reduces risk but **does not guarantee** absence of vulnerabilities.
- Seals are bound to a **specific commit SHA**. New commits require a new review.
- For production: set a strong `SEAL_SECRET_KEY`, use HTTPS, put behind auth/rate limits as needed, and use a persistent database.
