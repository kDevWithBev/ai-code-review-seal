from datetime import datetime, timezone
from typing import Any, Dict, List


def _sev_badge(sev: str) -> str:
    return sev.upper()


def build_report_md(review: Dict[str, Any], findings: List[Dict[str, Any]], result_meta: Dict[str, Any] | None = None) -> str:
    result_meta = result_meta or {}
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

    coverage = result_meta.get("coverage") or {}
    checks = result_meta.get("checks") or {}
    if coverage or checks or result_meta.get("llm_checks_performed") or result_meta.get("llm_limitations"):
        lines.append("## Safety checks & coverage")
        if checks:
            lines.append(f"- Heuristic checks: {'yes' if checks.get('heuristic') else 'no'}")
            lines.append(f"- LLM review: {'yes' if checks.get('llm') else 'no'}")
            lines.append(f"- Dependency manifest scan: {'yes' if checks.get('dependency_scan') else 'no'}")
            lines.append(f"- OSV vulnerability lookup (best effort): {'yes' if checks.get('osv_lookup_best_effort') else 'no'}")
            lines.append(f"- Full changed-file context fetched (best effort): {'yes' if checks.get('full_file_context_best_effort') else 'no'}")
            lines.append(f"- Secret redaction before LLM: {'yes' if checks.get('secret_redaction_before_llm') else 'no'}")
        if coverage:
            lines.append(f"- Files changed/reviewed: {coverage.get('files_changed', 0)}")
            lines.append(f"- Files with full context included: {coverage.get('files_with_full_context', 0)}")
            lines.append(f"- Potential secrets redacted before LLM: {coverage.get('llm_context_redactions', 0)}")
            if coverage.get('dependency_findings') is not None:
                lines.append(f"- Dependency/supply-chain findings: {coverage.get('dependency_findings', 0)}")
            if coverage.get('osv_findings') is not None:
                lines.append(f"- OSV-known dependency findings: {coverage.get('osv_findings', 0)}")
            skipped = coverage.get('skipped_context_files') or []
            if skipped:
                lines.append("- Some files were skipped for full-context fetch (size/binary/access): " + ", ".join([f"`{x.get('file')}` ({x.get('reason')})" for x in skipped[:5]]))
        llm_checks = result_meta.get('llm_checks_performed') or []
        if llm_checks:
            lines.append("- LLM checklist areas covered: " + ", ".join(llm_checks[:12]))
        llm_limits = result_meta.get('llm_limitations') or []
        if llm_limits:
            lines.append("- Limitations / needs human review: " + " | ".join(llm_limits[:6]))
        lines.append("- Not performed: runtime testing, penetration testing, proof-of-exploit, or full private dependency audit.")
        lines.append("")
    comp = result_meta.get("comparison") or {}
    if comp:
        lines.append("## What changed since previous review")
        lines.append(f"- Previous findings: {comp.get('previous_count', 0)}")
        lines.append(f"- Current findings: {comp.get('current_count', 0)}")
        lines.append(f"- Fixed: {comp.get('fixed_count', 0)}")
        lines.append(f"- Still open: {comp.get('still_open_count', 0)}")
        lines.append(f"- New: {comp.get('new_count', 0)}")
        for label, key in [("Fixed", "fixed"), ("Still open", "still_open"), ("New", "new")]:
            items = comp.get(key) or []
            if items:
                lines.append(f"- {label} examples:")
                for it in items[:5]:
                    lines.append(f"  - [{(it.get('severity') or 'info').upper()}] {it.get('file') or 'repo'}: {it.get('message')}")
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
