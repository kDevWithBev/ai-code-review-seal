from datetime import datetime, timezone
from typing import Any, Dict, List


def _sev_badge(sev: str) -> str:
    return sev.upper()


def build_report_md(review: Dict[str, Any], findings: List[Dict[str, Any]]) -> str:
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ")
    repo = f"{review['repo_owner']}/{review['repo_name']}"
    pr_line = f"- PR: #{review['pr_number']}\n" if review.get("pr_number") else ""
    ref_line = f"- Ref: `{review.get('ref')}`\n" if review.get("ref") else ""
    head = review.get("head_sha") or "N/A"
    passed = "PASS" if review.get("passed") else "FAIL"
    mode = review.get("mode") or "free"
    mode_label = "Paid LLM review (official seal eligible)" if mode == "llm" else "Free automated scan (no official seal)"
    seal_id = review.get("seal_id")
    seal_line = f"- Seal ID: `{seal_id}` (official, LLM-verified)\n" if seal_id else "- Seal: not issued\n"

    lines = []
    lines.append(f"# vibecodechkr Third-Party Code Review Report")
    lines.append("")
    lines.append(f"**Repository:** `{repo}`  ")
    lines.append(f"**Commit:** `{head}`  ")
    lines.append(f"**Reviewed at:** {now}  ")
    lines.append(f"**Review type:** {mode_label}  ")
    lines.append(f"**Result:** **{passed}** (score {review.get('score', 0)}/100)")
    lines.append("")
    lines.append("## Scope")
    lines.append("- Source: GitHub")
    if pr_line:
        lines.append(pr_line.rstrip())
    if ref_line:
        lines.append(ref_line.rstrip())
    lines.append(f"- Review ID: `{review['id']}`")
    lines.append(seal_line.rstrip())
    lines.append("")

    cost = review.get("cost_estimate")
    if cost:
        lines.append("## LLM review cost estimate")
        lines.append(f"- Model: `{cost.get('model')}`")
        if cost.get('llm_provider'):
            lines.append(f"- LLM provider: {cost.get('llm_provider')}")
        meta = cost.get('llm_meta') or {}
        if meta.get('provider'):
            lines.append(f"- LLM provider used: {meta.get('provider')}")
        if meta.get('operation_id'):
            lines.append(f"- Flovia operation ID: `{meta.get('operation_id')}`")
        if meta.get('response_id'):
            lines.append(f"- LLM response ID: `{meta.get('response_id')}`")
        if meta.get('status'):
            lines.append(f"- LLM response status: {meta.get('status')}")
        lines.append(f"- Files included in LLM context: {cost.get('files_included')} / {cost.get('files_considered')}")
        lines.append(f"- Estimated input/output tokens (per review): {cost.get('estimated_input_tokens')} / {cost.get('estimated_output_tokens')}")
        if cost.get('bundle_reviews'):
            lines.append(f"- Bundle: {cost.get('bundle_reviews')} LLM reviews (initial + re-reviews)")
        lines.append(f"- Estimated LLM/API cost (bundle): ${cost.get('llm_cost_usd', cost.get('estimated_api_cost_usd'))} USD")
        if cost.get('service_fee_usd') is not None:
            lines.append(f"- Service fee: ${cost.get('service_fee_usd')} USD")
        if cost.get('fee_usd') is not None:
            lines.append(f"- Network/ops + percent fee: ${cost.get('fee_usd')} USD")
        lines.append(f"- Estimated total: **${cost.get('estimated_total_usd', cost.get('total_usd'))} USD** (ETH quoted at payment time)")
        if cost.get('payment_note'):
            lines.append(f"- Payment note: {cost.get('payment_note')}")
        if cost.get('note'):
            lines.append(f"- Note: {cost.get('note')}")
        lines.append("")

    lines.append("## Independent review summary")
    lines.append(review.get("summary") or "No summary.")
    lines.append("")
    lines.append("## Findings & Recommended Actions")
    if not findings:
        lines.append("No issues were detected by the automated checks.")
        lines.append("")
        lines.append("**Recommended action:** Proceed with normal human review and merge checks (tests, CI, dependency audit). This independent third-party scan did not flag typical security issues in the reviewed diff, but it is not a guarantee.")
    else:
        lines.append("")
        lines.append("| Severity | Category | File | Issue | Recommended action |")
        lines.append("|---|---|---|---|---|")
        for f in findings:
            file = f.get("file") or "-"
            msg = (f.get("message") or "").replace("|", "\\|").replace("\n", " ")
            rec = (f.get("recommendation") or "").replace("|", "\\|").replace("\n", " ")
            lines.append(f"| {_sev_badge(f.get('severity','info'))} | {f.get('category','')} | `{file}` | {msg} | {rec} |")
        lines.append("")
        lines.append("### Priority actions (do these first)")
        blockers = [f for f in findings if f.get("severity") in ("critical", "high")]
        if blockers:
            for i, f in enumerate(blockers, 1):
                lines.append(f"{i}. **[{f.get('severity','').upper()}] {f.get('file') or 'repo'}** — {f.get('message')} ")
                lines.append(f"   - Action: {f.get('recommendation')}")
        else:
            lines.append("- No critical/high blockers. Address medium/low items and re-run the review.")

    lines.append("")
    lines.append("## How to resubmit")
    lines.append("1. Apply the recommended actions above.")
    lines.append("2. Push your fixes to the same GitHub PR/branch.")
    lines.append("3. In the app, open this review and click **Resubmit / Re-run review** to scan the latest commit.")
    if mode == "llm":
        lines.append("4. When this paid LLM review passes (no critical/high issues, score >= 80), an official verified seal is issued.")
    else:
        lines.append("4. Free scans do not issue the official seal. Use the **Paid LLM review** option for an official verifiable seal.")

    lines.append("")
    lines.append("## Verification")
    if seal_id:
        lines.append("This review issued an official seal. Verify it on the app's Verify page using the Seal ID or the verification link embedded in the seal. The seal image alone is not proof; verification requires the signed seal record held by the app.")
    else:
        lines.append("No official seal was issued for this review. Official seals are issued only for passing paid LLM reviews, so users can rely on verification by an outside source.")
    lines.append("")
    lines.append("---")
    lines.append("_vibecodechkr is an independent third-party automated review. It helps check for typical security issues but does not guarantee the absence of vulnerabilities._")
    return "\n".join(lines) + "\n"
