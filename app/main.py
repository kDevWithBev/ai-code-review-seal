import json
import os
import uuid
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from fastapi import FastAPI, Form, HTTPException, Request
from fastapi.responses import FileResponse, HTMLResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from .config import (
    APP_BASE_URL,
    REPORTS_DIR,
    LLM_API_KEY,
    LLM_PROVIDER,
    LLM_FALLBACK,
    ALLOW_UNPAID_LLM_REVIEWS,
    BILLING_ACCESS_TOKEN,
    LLM_BUNDLE_REVIEWS,
    PAYMENT_RECEIVER_ADDRESS,
    ETH_CHAIN_ID,
    ETH_CHAIN_NAME,
)
from .db import db, init_db
from .github_client import (
    GitHubError,
    fetch_commit_files,
    fetch_latest_commit_sha,
    fetch_pr,
    fetch_pr_files,
    fetch_file_text,
    parse_github_input,
)
from .reporting import build_report_md
from .reviewer import estimate_llm_cost, heuristic_review, llm_review, merge_reviews, LLMReviewError
from .payments import PaymentError, build_quote, normalize_address, verify_eth_payment
from .seal import (
    decode_seal_token,
    make_payload,
    make_seal_token,
    new_seal_id,
    render_seal_image,
    sign_payload,
    verify_signature,
)

app = FastAPI(title="vibecodechkr", description="Independent third-party GitHub code review with verifiable security seals")
BASE = Path(__file__).resolve().parent.parent
app.mount("/static", StaticFiles(directory=str(BASE / "static")), name="static")
templates = Jinja2Templates(directory=str(BASE / "templates"))


@app.on_event("startup")
def _startup():
    init_db()


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _row_to_dict(row) -> Dict[str, Any]:
    if row is None:
        return None
    return dict(row)


def _get_review(review_id: str) -> Dict[str, Any]:
    with db() as conn:
        row = conn.execute("SELECT * FROM reviews WHERE id = ?", (review_id,)).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="Review not found")
    return _row_to_dict(row)


def _get_findings(review_id: str) -> List[Dict[str, Any]]:
    with db() as conn:
        rows = conn.execute("SELECT * FROM findings WHERE review_id = ? ORDER BY id", (review_id,)).fetchall()
    return [dict(r) for r in rows]


def _finding_key(f: Dict[str, Any]) -> tuple:
    return (
        (f.get("severity") or "").lower(),
        (f.get("category") or "").lower(),
        f.get("file") or "",
        (f.get("message") or "").strip()[:200],
    )


def _compare_findings(previous: List[Dict[str, Any]], current: List[Dict[str, Any]]) -> Dict[str, Any]:
    prev_keys = {_finding_key(f) for f in previous}
    cur_keys = {_finding_key(f) for f in current}
    fixed = [f for f in previous if _finding_key(f) not in cur_keys]
    still_open = [f for f in current if _finding_key(f) in prev_keys]
    new = [f for f in current if _finding_key(f) not in prev_keys]
    return {
        "previous_count": len(previous),
        "current_count": len(current),
        "fixed_count": len(fixed),
        "still_open_count": len(still_open),
        "new_count": len(new),
        "fixed": fixed[:20],
        "still_open": still_open[:20],
        "new": new[:20],
    }


def _get_seal_for_review(review_id: str) -> Optional[Dict[str, Any]]:
    with db() as conn:
        row = conn.execute("SELECT * FROM seals WHERE review_id = ? ORDER BY created_at DESC LIMIT 1", (review_id,)).fetchone()
    return _row_to_dict(row) if row else None


def _get_seal(seal_id: str) -> Optional[Dict[str, Any]]:
    with db() as conn:
        row = conn.execute("SELECT * FROM seals WHERE id = ?", (seal_id,)).fetchone()
    return _row_to_dict(row) if row else None


def _should_fetch_full_file(path: str) -> bool:
    base = (path or "").rsplit("/", 1)[-1].lower()
    ext = ('.' + base.rsplit('.',1)[-1]) if '.' in base else ''
    allow_ext = {'.py','.js','.ts','.tsx','.jsx','.go','.rs','.rb','.php','.java','.kt','.swift','.c','.cc','.cpp','.h','.cs','.sh','.sql','.vue','.svelte','.yml','.yaml','.toml','.json','.env','.conf','.md','.txt'}
    names = {'dockerfile','package.json','requirements.txt','pyproject.toml','cargo.toml','go.mod','gemfile','composer.json','render.yaml','render.yml'}
    return base in names or ext in allow_ext


async def _enrich_files_with_content(owner: str, repo: str, ref: str, files: List[Dict[str, Any]]) -> Dict[str, Any]:
    enriched = []
    full_files = 0
    skipped = []
    for f in files:
        item = dict(f)
        name = item.get("filename") or item.get("path")
        status = (item.get("status") or "").lower()
        if name and ref and status != "removed" and _should_fetch_full_file(name):
            info = await fetch_file_text(owner, repo, name, ref)
            if not info.get("skipped") and info.get("text"):
                item["content_text"] = info["text"]
                item["content_size"] = info.get("size")
                full_files += 1
            else:
                skipped.append({"file": name, "reason": info.get("reason")})
        enriched.append(item)
    return {"files": enriched, "full_files_fetched": full_files, "skipped_content": skipped[:30]}


async def _resolve_target(owner: str, repo: str, pr_number: Optional[int], ref: Optional[str]):
    head_sha = None
    files = []
    resolved_ref = ref
    if pr_number:
        pr = await fetch_pr(owner, repo, pr_number)
        head_sha = pr["head"]["sha"]
        resolved_ref = pr["head"]["ref"]
        files = await fetch_pr_files(owner, repo, pr_number)
    else:
        head_sha = await fetch_latest_commit_sha(owner, repo, ref)
        files = await fetch_commit_files(owner, repo, head_sha)
    enrich = await _enrich_files_with_content(owner, repo, head_sha or resolved_ref or ref or "HEAD", files)
    return head_sha, resolved_ref, enrich["files"], enrich


def _llm_allowed(billing_token: Optional[str]) -> bool:
    if ALLOW_UNPAID_LLM_REVIEWS:
        return True
    if BILLING_ACCESS_TOKEN and billing_token and billing_token.strip() == BILLING_ACCESS_TOKEN:
        return True
    return False


def _llm_available() -> bool:
    return bool(LLM_API_KEY) or bool(LLM_FALLBACK and LLM_FALLBACK.get("api_key"))


def _payments_configured() -> bool:
    return bool(PAYMENT_RECEIVER_ADDRESS)


def _issue_seal(review_id: str) -> Optional[Dict[str, Any]]:
    review = _get_review(review_id)
    # only issue for passing LLM reviews
    if not review.get("passed") or (review.get("mode") != "llm"):
        return None
    existing = _get_seal_for_review(review_id)
    if existing:
        return existing

    seal_id = new_seal_id()
    payload = make_payload(
        seal_id=seal_id,
        review_id=review["id"],
        repo_full_name=f"{review['repo_owner']}/{review['repo_name']}",
        head_sha=review.get("head_sha") or "",
        score=int(review.get("score") or 0),
    )
    # add explicit mode/type fields for policy clarity
    payload["mode"] = review.get("mode", "llm")
    payload["seal_type"] = "official_llm"

    signature = sign_payload(payload)
    token = make_seal_token(seal_id, payload, signature)
    image_path = str(render_seal_image(
        seal_id=seal_id,
        repo_full_name=f"{review['repo_owner']}/{review['repo_name']}",
        head_sha=review.get("head_sha") or "",
        score=int(review.get("score") or 0),
        issued_at=payload["issued_at"],
    ))

    with db() as conn:
        conn.execute(
            """INSERT INTO seals (id, review_id, created_at, repo_full_name, head_sha, score, status, signature, payload_json, seal_token, image_path)
               VALUES (?, ?, ?, ?, ?, ?, 'valid', ?, ?, ?, ?)""",
            (seal_id, review_id, payload["issued_at"], f"{review['repo_owner']}/{review['repo_name']}", review.get("head_sha"), review.get("score") or 0, signature, json.dumps(payload), token, image_path),
        )
        conn.execute("UPDATE reviews SET seal_id=? WHERE id=?", (seal_id, review_id))
    return _get_seal(seal_id)


def _get_quote(quote_id: str) -> Optional[Dict[str, Any]]:
    with db() as conn:
        row = conn.execute("SELECT * FROM payment_quotes WHERE id = ?", (quote_id,)).fetchone()
    return dict(row) if row else None


def _mark_quote_used(quote_id: str, review_id: str):
    with db() as conn:
        row = conn.execute("SELECT bundle_remaining FROM payment_quotes WHERE id=?", (quote_id,)).fetchone()
        if not row:
            return
        remaining = int(row["bundle_remaining"] or 0) - 1
        status = "used" if remaining <= 0 else "paid"
        conn.execute(
            "UPDATE payment_quotes SET bundle_remaining=?, status=?, used_review_id=? WHERE id=?",
            (max(0, remaining), status, review_id, quote_id),
        )


async def _run_review(
    owner: str,
    repo: str,
    pr_number: Optional[int],
    ref: Optional[str],
    parent_review_id: Optional[str] = None,
    mode: str = "free",
    billing_token: Optional[str] = None,
    payment_quote_id: Optional[str] = None,
    payer_wallet: Optional[str] = None,
    payment_tx_hash: Optional[str] = None,
) -> str:
    mode = "llm" if mode == "llm" else "free"
    quote = None
    if mode == "llm":
        if not _llm_available():
            raise GitHubError("LLM review is not configured on this server (missing LLM_API_KEY / FLOVIA_API_KEY).")
        if payment_quote_id:
            quote = _get_quote(payment_quote_id)
            if not quote:
                raise GitHubError("Payment quote not found. Please estimate and pay again.")
            if quote.get("status") not in ("paid", "quoted"):
                raise GitHubError(f"Payment quote is not usable (status: {quote.get('status')}).")
            if int(quote.get("bundle_remaining") or 0) <= 0:
                raise GitHubError("This paid review bundle has no remaining reviews. Please purchase a new bundle.")
            if quote.get("expires_at") and int(quote["expires_at"]) < int(datetime.now(timezone.utc).timestamp()):
                if quote.get("status") != "paid":
                    raise GitHubError("Payment quote expired. Please estimate again.")
            if quote.get("repo_owner") != owner or quote.get("repo_name") != repo:
                raise GitHubError("Payment quote does not match this repository.")
            if (quote.get("pr_number") or None) != (pr_number or None):
                raise GitHubError("Payment quote does not match this PR.")
        elif not _llm_allowed(billing_token):
            raise GitHubError("Paid LLM review requires a verified ETH payment (or an owner billing token).")

    review_id = "rev_" + uuid.uuid4().hex[:12]
    created = now_iso()

    head_sha, resolved_ref, files, context = await _resolve_target(owner, repo, pr_number, ref)

    cost_estimate = None
    if mode == "llm":
        single = estimate_llm_cost(files)
        from .payments import apply_fees
        bundle_subtotal = round(single.get("estimated_total_usd", 0) * LLM_BUNDLE_REVIEWS, 6)
        priced = apply_fees(bundle_subtotal)
        llm_provider = LLM_PROVIDER
        cost_estimate = {
            **single,
            "llm_provider": llm_provider,
            "llm_base_url": (os.environ.get("FLOVIA_API_BASE") or os.environ.get("LLM_API_BASE") or ""),
            "bundle_reviews": LLM_BUNDLE_REVIEWS,
            "bundle_note": f"Includes {LLM_BUNDLE_REVIEWS} LLM reviews total (1 initial + {max(0, LLM_BUNDLE_REVIEWS-1)} re-reviews after fixes).",
            "llm_cost_usd": priced.get("llm_cost_usd", bundle_subtotal),
            "service_fee_usd": priced.get("service_fee_usd", 0),
            "percent_fee_usd": priced.get("percent_fee_usd", 0),
            "network_fee_usd": priced.get("network_fee_usd", priced.get("flat_fee_usd")),
            "subtotal_usd": priced.get("subtotal_usd"),
            "fee_usd": priced.get("fee_usd"),
            "total_usd": priced.get("total_usd"),
            "estimated_total_usd": priced.get("total_usd"),
            "context": context,
            "payment_note": "Owner billing-token bypass (no ETH payment charged)." if (billing_token and not quote) else None,
        }
        if quote and quote.get("estimate_json"):
            try:
                paid_est = json.loads(quote["estimate_json"])
                paid_est["paid_quote_id"] = quote["id"]
                paid_est["paid_tx_hash"] = quote.get("tx_hash")
                paid_est["bundle_remaining_before_this_run"] = quote.get("bundle_remaining")
                paid_est["context"] = context
                cost_estimate = paid_est
            except Exception:
                pass

    with db() as conn:
        conn.execute(
            """INSERT INTO reviews (id, created_at, updated_at, repo_url, repo_owner, repo_name, pr_number, ref, head_sha, status, passed, score, summary, report_md, parent_review_id, mode, seal_eligible, cost_estimate_json, payment_quote_id, payment_tx_hash, payer_wallet)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', 0, 0, '', '', ?, ?, 0, ?, ?, ?, ?)""",
            (review_id, created, created, f"https://github.com/{owner}/{repo}", owner, repo, pr_number, resolved_ref, head_sha, parent_review_id, mode, json.dumps(cost_estimate) if cost_estimate else None, payment_quote_id, payment_tx_hash or (quote.get("tx_hash") if quote else None), payer_wallet or (quote.get("wallet_address") if quote else None)),
        )

    heur = heuristic_review(files)
    from .reviewer import _dependency_findings, osv_check_dependencies
    dep_findings = [asdict(f) for f in _dependency_findings(files)]
    osv_findings = [asdict(f) for f in await osv_check_dependencies(files)]
    llm = None
    if mode == "llm":
        if not _llm_available():
            raise GitHubError("Paid LLM review is not configured: no LLM provider API key is set. Configure FLOVIA_API_KEY and/or OPENROUTER_API_KEY on the server, then redeploy.")
        try:
            llm = await llm_review(files, heur)
        except LLMReviewError as e:
            raise GitHubError(str(e))
    result = merge_reviews(heur, llm, extra_findings=dep_findings + osv_findings)
    result["coverage"] = {
        "files_changed": len(files),
        "files_with_full_context": context.get("full_files_fetched", 0),
        "skipped_context_files": context.get("skipped_content", [])[:10],
        "dependency_findings": len(dep_findings),
        "osv_findings": len(osv_findings),
        "llm_context_redactions": ((llm or {}).get("meta") or {}).get("context", {}).get("redactions", 0) if isinstance(llm, dict) else 0,
    }
    result["checks"] = {
        "heuristic": True,
        "llm": mode == "llm",
        "dependency_scan": True,
        "osv_lookup_best_effort": True,
        "full_file_context_best_effort": True,
        "secret_redaction_before_llm": mode == "llm",
    }
    if parent_review_id:
        try:
            prev = _get_findings(parent_review_id)
            result["comparison"] = _compare_findings(prev, result.get("findings", []))
        except Exception:
            pass
    if mode == "llm" and llm is None:
        # Should not happen when configured; keep explicit.
        raise GitHubError("Paid LLM review did not produce an LLM result. Check LLM configuration and redeploy to latest version.")
    if mode == "llm" and isinstance(llm, dict) and llm.get("meta") and cost_estimate is not None:
        cost_estimate["llm_meta"] = llm.get("meta")

    seal_eligible = 1 if mode == "llm" else 0
    passed = bool(result["passed"])

    review_row = {
        "id": review_id,
        "repo_owner": owner,
        "repo_name": repo,
        "pr_number": pr_number,
        "ref": resolved_ref,
        "head_sha": head_sha,
        "passed": passed,
        "score": result["score"],
        "summary": result["summary"],
        "seal_id": None,
        "mode": mode,
        "seal_eligible": seal_eligible,
        "cost_estimate": cost_estimate,
    }
    report_md = build_report_md(review_row, result["findings"], result_meta=result)
    report_path = REPORTS_DIR / f"{review_id}.md"
    report_path.write_text(report_md, encoding="utf-8")

    status = "passed" if passed else "failed"
    with db() as conn:
        conn.execute(
            """UPDATE reviews SET updated_at=?, status=?, passed=?, score=?, summary=?, report_md=?, report_path=?, seal_eligible=?, cost_estimate_json=? WHERE id=?""",
            (now_iso(), status, 1 if passed else 0, result["score"], result["summary"], report_md, str(report_path), seal_eligible, json.dumps(cost_estimate) if cost_estimate else None, review_id),
        )
        for f in result["findings"]:
            conn.execute(
                """INSERT INTO findings (review_id, severity, category, file, line, message, recommendation)
                   VALUES (?, ?, ?, ?, ?, ?, ?)""",
                (review_id, f.get("severity", "info"), f.get("category", "general"), f.get("file"), f.get("line"), f.get("message", ""), f.get("recommendation", "")),
            )

    if mode == "llm" and quote:
        _mark_quote_used(quote["id"], review_id)

    if passed and seal_eligible:
        seal = _issue_seal(review_id)
        if seal:
            review_row["seal_id"] = seal["id"]
            report_md = build_report_md(review_row, result["findings"], result_meta=result)
            report_path.write_text(report_md, encoding="utf-8")
            with db() as conn:
                conn.execute("UPDATE reviews SET report_md=?, report_path=? WHERE id=?", (report_md, str(report_path), review_id))

    return review_id


@app.get("/", response_class=HTMLResponse)
async def index(request: Request):
    with db() as conn:
        rows = conn.execute("SELECT * FROM reviews ORDER BY created_at DESC LIMIT 20").fetchall()
    reviews = [dict(r) for r in rows]
    return templates.TemplateResponse(request, "index.html", {
        "request": request,
        "reviews": reviews,
        "app_base_url": APP_BASE_URL,
        "llm_available": _llm_available(),
        "llm_paid_mode": not ALLOW_UNPAID_LLM_REVIEWS,
        "payments_configured": _payments_configured(),
        "payment_receiver": PAYMENT_RECEIVER_ADDRESS,
        "eth_chain_id": ETH_CHAIN_ID,
        "eth_chain_name": ETH_CHAIN_NAME,
        "bundle_reviews": LLM_BUNDLE_REVIEWS,
    })


@app.post("/review")
async def create_review(
    repo_url: str = Form(...),
    pr_number: Optional[str] = Form(None),
    ref: Optional[str] = Form(None),
    mode: str = Form("free"),
    billing_token: Optional[str] = Form(None),
    payment_quote_id: Optional[str] = Form(None),
):
    pr_num = int(pr_number) if pr_number and str(pr_number).strip().isdigit() else None
    ref_val = ref.strip() if ref and ref.strip() else None
    try:
        owner, repo, pr_from_url = parse_github_input(repo_url, pr_num)
        pr_final = pr_from_url or pr_num
        review_id = await _run_review(owner, repo, pr_final, ref_val, None, mode=mode, billing_token=billing_token, payment_quote_id=payment_quote_id)
    except GitHubError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Review failed: {e}")
    return RedirectResponse(url=f"/reviews/{review_id}", status_code=303)


@app.post("/reviews/{review_id}/rerun")
async def rerun_review(review_id: str, mode: Optional[str] = Form(None), billing_token: Optional[str] = Form(None), payment_quote_id: Optional[str] = Form(None)):
    review = _get_review(review_id)
    use_mode = mode or review.get("mode") or "free"
    # allow reuse of original payment bundle for reruns
    pqid = payment_quote_id or review.get("payment_quote_id")
    try:
        new_id = await _run_review(
            review["repo_owner"], review["repo_name"], review.get("pr_number"), review.get("ref"),
            parent_review_id=review_id, mode=use_mode, billing_token=billing_token, payment_quote_id=pqid,
            payer_wallet=review.get("payer_wallet"), payment_tx_hash=review.get("payment_tx_hash"),
        )
    except GitHubError as e:
        raise HTTPException(status_code=400, detail=str(e))
    with db() as conn:
        conn.execute("UPDATE reviews SET status='resubmitted', updated_at=? WHERE id=?", (now_iso(), review_id))
    return RedirectResponse(url=f"/reviews/{new_id}", status_code=303)


def _estimate_payload(owner, repo, pr_number, ref, head_sha, files, eth_usd: float | None = None):
    single = estimate_llm_cost(files)
    bundle_reviews = LLM_BUNDLE_REVIEWS
    subtotal = round(single["estimated_total_usd"] * bundle_reviews, 6)
    from .payments import apply_fees
    priced = apply_fees(subtotal)
    eth_amount = (priced["total_usd"] / eth_usd) if eth_usd and eth_usd > 0 else None
    return {
        "repo": f"{owner}/{repo}",
        "ref": ref,
        "commit": head_sha,
        "pr_number": pr_number,
        "single_review": single,
        "bundle_reviews": bundle_reviews,
        "bundle_note": f"Includes {bundle_reviews} LLM reviews total (1 initial + {max(0, bundle_reviews-1)} re-reviews after fixes).",
        "llm_cost_usd": priced.get("llm_cost_usd", priced["subtotal_usd"]),
        "service_fee_usd": priced.get("service_fee_usd", 0),
        "percent_fee_usd": priced.get("percent_fee_usd", 0),
        "network_fee_usd": priced.get("network_fee_usd", priced["flat_fee_usd"]),
        "subtotal_usd": priced["subtotal_usd"],
        "fee_usd": priced["fee_usd"],
        "total_usd": priced["total_usd"],
        "fee_percent": priced["fee_percent"],
        "flat_fee_usd": priced["flat_fee_usd"],
        "estimated_total_usd": priced["total_usd"],
        "eth_usd": eth_usd,
        "estimated_total_eth": round(eth_amount, 8) if eth_amount else None,
        "payment_currency": "ETH",
        "payment_chain": ETH_CHAIN_NAME,
        "model": single.get("model"),
        "files_included": single.get("files_included"),
        "files_considered": single.get("files_considered"),
        "estimated_input_tokens": single.get("estimated_input_tokens"),
        "estimated_output_tokens": single.get("estimated_output_tokens"),
        "estimated_api_cost_usd": round(single.get("estimated_api_cost_usd", 0) * bundle_reviews, 6),
        "note": single.get("note"),
    }


@app.post("/estimate")
async def estimate(
    repo_url: str = Form(...),
    pr_number: Optional[str] = Form(None),
    ref: Optional[str] = Form(None),
):
    pr_num = int(pr_number) if pr_number and str(pr_number).strip().isdigit() else None
    ref_val = ref.strip() if ref and ref.strip() else None
    try:
        owner, repo, pr_from_url = parse_github_input(repo_url, pr_num)
        pr_final = pr_from_url or pr_num
        head_sha, resolved_ref, files, context = await _resolve_target(owner, repo, pr_final, ref_val)
        eth_usd = None
        try:
            from .payments import fetch_eth_usd_price
            eth_usd = await fetch_eth_usd_price()
        except Exception:
            eth_usd = None
        payload = _estimate_payload(owner, repo, pr_final, resolved_ref, head_sha, files, eth_usd=eth_usd)
        payload["context"] = {"full_files_fetched": context.get("full_files_fetched", 0), "files_changed": len(files)}
        return payload
    except GitHubError as e:
        raise HTTPException(status_code=400, detail=str(e))


@app.post("/quote")
async def create_quote(
    repo_url: str = Form(...),
    pr_number: Optional[str] = Form(None),
    ref: Optional[str] = Form(None),
    wallet_address: str = Form(...),
):
    if not _payments_configured():
        raise HTTPException(status_code=400, detail="ETH payments are not configured on this server (missing PAYMENT_RECEIVER_ADDRESS).")
    pr_num = int(pr_number) if pr_number and str(pr_number).strip().isdigit() else None
    ref_val = ref.strip() if ref and ref.strip() else None
    try:
        wallet = normalize_address(wallet_address)
        owner, repo, pr_from_url = parse_github_input(repo_url, pr_num)
        pr_final = pr_from_url or pr_num
        head_sha, resolved_ref, files, _context = await _resolve_target(owner, repo, pr_final, ref_val)
        from .payments import fetch_eth_usd_price
        eth_usd = await fetch_eth_usd_price()
        est = _estimate_payload(owner, repo, pr_final, resolved_ref, head_sha, files, eth_usd=eth_usd)
        # quote is based on LLM/API bundle cost; service + network/ops fees are added by build_quote/apply_fees
        quote = await build_quote(float(est["llm_cost_usd"]))
        quote_id = "q_" + uuid.uuid4().hex[:16]
        with db() as conn:
            conn.execute(
                """INSERT INTO payment_quotes (id, created_at, expires_at, repo_url, repo_owner, repo_name, pr_number, ref, head_sha, wallet_address, subtotal_usd, fee_usd, total_usd, eth_usd, amount_wei, amount_eth, receiver, chain_id, estimate_json, status, bundle_total, bundle_remaining)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'quoted', ?, ?)""",
                (quote_id, now_iso(), int(quote["expires_at"]), f"https://github.com/{owner}/{repo}", owner, repo, pr_final, resolved_ref, head_sha, wallet,
                 quote["subtotal_usd"], quote["fee_usd"], quote["total_usd"], quote["eth_usd"], str(quote["amount_wei"]), quote["amount_eth_str"],
                 quote["receiver"], int(quote["chain_id"]), json.dumps(est), LLM_BUNDLE_REVIEWS, LLM_BUNDLE_REVIEWS),
            )
        return {
            "quote_id": quote_id,
            **est,
            "payment": {
                "receiver": quote["receiver"],
                "chain_id": quote["chain_id"],
                "chain_name": quote.get("chain_name", ETH_CHAIN_NAME),
                "amount_wei": str(quote["amount_wei"]),
                "amount_eth": quote["amount_eth_str"],
                "eth_usd": quote["eth_usd"],
                "expires_at": quote["expires_at"],
                "wallet_address": wallet,
            },
        }
    except PaymentError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except GitHubError as e:
        raise HTTPException(status_code=400, detail=str(e))


@app.post("/pay/confirm")
async def confirm_payment(
    quote_id: str = Form(...),
    tx_hash: str = Form(...),
    wallet_address: str = Form(...),
):
    quote = _get_quote(quote_id)
    if not quote:
        raise HTTPException(status_code=404, detail="Quote not found.")
    if quote.get("status") == "paid" and quote.get("tx_hash"):
        return {"ok": True, "quote_id": quote_id, "status": quote["status"], "bundle_remaining": quote.get("bundle_remaining"), "tx_hash": quote.get("tx_hash")}
    try:
        wallet = normalize_address(wallet_address)
        if wallet != normalize_address(quote["wallet_address"]):
            raise PaymentError("Connected wallet does not match the quoted wallet.")
        result = await verify_eth_payment(
            tx_hash=tx_hash,
            expected_to=quote["receiver"],
            expected_wei=str(quote["amount_wei"]),
            expected_from=wallet,
        )
        # ensure tx hash not reused
        with db() as conn:
            existing = conn.execute("SELECT id FROM payment_quotes WHERE tx_hash=? AND id!=?", (result["tx_hash"], quote_id)).fetchone()
            if existing:
                raise PaymentError("This transaction hash was already used for another quote.")
            conn.execute("UPDATE payment_quotes SET status='paid', tx_hash=? WHERE id=?", (result["tx_hash"], quote_id))
        quote2 = _get_quote(quote_id)
        return {"ok": True, "quote_id": quote_id, "status": quote2["status"], "bundle_remaining": quote2.get("bundle_remaining"), "tx_hash": result["tx_hash"], "block_number": result["block_number"]}
    except PaymentError as e:
        raise HTTPException(status_code=400, detail=str(e))


@app.get("/reviews/{review_id}", response_class=HTMLResponse)
async def review_detail(request: Request, review_id: str):
    review = _get_review(review_id)
    findings = _get_findings(review_id)
    seal = _get_seal_for_review(review_id)
    counts: Dict[str, int] = {}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    cost_estimate = None
    if review.get("cost_estimate_json"):
        try:
            cost_estimate = json.loads(review["cost_estimate_json"])
        except Exception:
            cost_estimate = None
    quote = _get_quote(review["payment_quote_id"]) if review.get("payment_quote_id") else None
    return templates.TemplateResponse(request, "review.html", {
        "request": request,
        "review": review,
        "findings": findings,
        "seal": seal,
        "counts": counts,
        "cost_estimate": cost_estimate,
        "quote": quote,
        "llm_available": _llm_available(),
        "llm_paid_mode": not ALLOW_UNPAID_LLM_REVIEWS,
        "payments_configured": _payments_configured(),
        "bundle_reviews": LLM_BUNDLE_REVIEWS,
        "app_base_url": APP_BASE_URL,
    })


@app.get("/reviews/{review_id}/report.md")
async def download_report(review_id: str):
    review = _get_review(review_id)
    path = review.get("report_path")
    if not path or not Path(path).exists():
        findings = _get_findings(review_id)
        if review.get("cost_estimate_json"):
            try:
                review["cost_estimate"] = json.loads(review["cost_estimate_json"])
            except Exception:
                pass
        report_md = build_report_md(review, findings)
        p = REPORTS_DIR / f"{review_id}.md"
        p.write_text(report_md, encoding="utf-8")
        path = str(p)
    return FileResponse(path, media_type="text/markdown", filename=f"{review_id}-code-review-report.md")


@app.get("/seal/{seal_id}/download")
async def download_seal(seal_id: str):
    seal = _get_seal(seal_id)
    if not seal:
        raise HTTPException(status_code=404, detail="Seal not found")
    path = seal.get("image_path")
    if not path or not Path(path).exists():
        raise HTTPException(status_code=404, detail="Seal image not found")
    return FileResponse(path, media_type="image/png", filename=f"{seal_id}.png")


@app.get("/seal/{seal_id}/token")
async def seal_token(seal_id: str):
    seal = _get_seal(seal_id)
    if not seal:
        raise HTTPException(status_code=404, detail="Seal not found")
    return {"seal_id": seal_id, "token": seal["seal_token"], "verify_url": f"{APP_BASE_URL}/verify/{seal_id}"}


@app.get("/legal", response_class=HTMLResponse)
async def legal_page(request: Request):
    return templates.TemplateResponse(request, "legal.html", {"request": request, "app_base_url": APP_BASE_URL})


@app.get("/terms", response_class=HTMLResponse)
async def terms_page(request: Request):
    return templates.TemplateResponse(request, "legal.html", {"request": request, "app_base_url": APP_BASE_URL})


@app.get("/privacy", response_class=HTMLResponse)
async def privacy_page(request: Request):
    return templates.TemplateResponse(request, "legal.html", {"request": request, "app_base_url": APP_BASE_URL})


@app.get("/verify/{seal_id}", response_class=HTMLResponse)
async def verify_page(request: Request, seal_id: str):
    result = _verify_seal_id(seal_id)
    return templates.TemplateResponse(request, "verify.html", {"request": request, "result": result, "seal_id": seal_id, "app_base_url": APP_BASE_URL})


@app.get("/api/verify/{seal_id}")
async def verify_api(seal_id: str):
    return _verify_seal_id(seal_id)


@app.post("/api/verify-token")
async def verify_token_api(token: str = Form(...)):
    try:
        decoded = decode_seal_token(token)
        seal_id = decoded.get("seal_id")
        payload = decoded.get("p")
        sig = decoded.get("s")
        if not seal_id or not payload or not sig:
            return {"valid": False, "reason": "Malformed token"}
        if not verify_signature(payload, sig):
            return {"valid": False, "reason": "Invalid signature (token was tampered with or not issued by this app)"}
        seal = _get_seal(seal_id)
        if not seal:
            return {"valid": False, "reason": "Seal not found in registry"}
        if seal.get("status") != "valid":
            return {"valid": False, "reason": f"Seal status is {seal.get('status')}"}
        stored_payload = json.loads(seal["payload_json"])
        if stored_payload != payload:
            return {"valid": False, "reason": "Token payload does not match issued seal record"}
        return {
            "valid": True,
            "seal_id": seal_id,
            "repo": payload.get("repo"),
            "commit": payload.get("commit"),
            "score": payload.get("score"),
            "issued_at": payload.get("issued_at"),
            "mode": payload.get("mode"),
            "seal_type": payload.get("seal_type"),
            "message": "Seal is authentic and was issued by this app for the listed commit.",
        }
    except Exception:
        return {"valid": False, "reason": "Invalid or corrupted token"}


def _verify_seal_id(seal_id: str) -> Dict[str, Any]:
    seal = _get_seal(seal_id)
    if not seal:
        return {"valid": False, "seal_id": seal_id, "reason": "Seal not found. It was not issued by this app or the ID is incorrect."}
    payload = json.loads(seal["payload_json"])
    sig_ok = verify_signature(payload, seal["signature"])
    if not sig_ok:
        return {"valid": False, "seal_id": seal_id, "reason": "Stored seal signature is invalid (record corrupted)."}
    if seal.get("status") != "valid":
        return {"valid": False, "seal_id": seal_id, "reason": f"Seal status is {seal.get('status')}."}
    review = _get_review(seal["review_id"])
    return {
        "valid": True,
        "seal_id": seal_id,
        "repo": seal.get("repo_full_name"),
        "commit": seal.get("head_sha"),
        "score": seal.get("score"),
        "issued_at": seal.get("created_at"),
        "review_id": seal.get("review_id"),
        "review_passed": bool(review.get("passed")),
        "mode": payload.get("mode", review.get("mode")),
        "seal_type": payload.get("seal_type", "official_llm"),
        "verify_url": f"{APP_BASE_URL}/verify/{seal_id}",
        "message": "Authentic official seal. This commit passed the paid LLM-assisted security code review on this app.",
    }


@app.get("/embed/{seal_id}.svg")
async def seal_embed_svg(seal_id: str):
    result = _verify_seal_id(seal_id)
    ok = result.get("valid")
    label = "official ai review"
    status = "VERIFIED PASS" if ok else "NOT VERIFIED"
    color = "#2ea44f" if ok else "#b42318"
    svg = f"""<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"260\" height=\"34\" role=\"img\" aria-label=\"{label}: {status}\">
  <linearGradient id=\"b\" x2=\"0\" y2=\"100%\"><stop offset=\"0\" stop-color=\"#fff\" stop-opacity=\".1\"/><stop offset=\"1\" stop-opacity=\".1\"/></linearGradient>
  <mask id=\"a\"><rect width=\"260\" height=\"34\" rx=\"6\" fill=\"#fff\"/></mask>
  <g mask=\"url(#a)\">
    <rect width=\"130\" height=\"34\" fill=\"#2b2b2b\"/>
    <rect x=\"130\" width=\"130\" height=\"34\" fill=\"{color}\"/>
    <rect width=\"260\" height=\"34\" fill=\"url(#b)\"/>
  </g>
  <g fill=\"#fff\" text-anchor=\"middle\" font-family=\"DejaVu Sans,Verdana,Geneva,sans-serif\" font-size=\"12\">
    <text x=\"65\" y=\"22\">{label}</text>
    <text x=\"195\" y=\"22\">{status}</text>
  </g>
</svg>"""
    return HTMLResponse(content=svg, media_type="image/svg+xml")


@app.get("/health")
async def health():
    return {"ok": True}
