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
    seal_line = f"- Seal ID: `{review.get('seal_id')}`\n" if review.get("seal_id") else "- Seal: not issued (review did not pass)\n"

    lines = []
    lines.append(f"# AI Code Review Report")
    lines.append("")
    lines.append(f"**Repository:** `{repo}`  ")
    lines.append(f"**Commit:** `{head}`  ")
    lines.append(f"**Reviewed at:** {now}  ")
    lines.append(f"**Result:** **{passed}** (score {review.get('score', 0)}/100)")
    lines.append("")
    lines.append("## Scope")
    lines.append(f"- Source: GitHub")
    if pr_line:
        lines.append(pr_line.rstrip())
    if ref_line:
        lines.append(ref_line.rstrip())
    lines.append(f"- Review ID: `{review['id']}`")
    lines.append(seal_line.rstrip())
    lines.append("")
    lines.append("## Summary")
    lines.append(review.get("summary") or "No summary.")
    lines.append("")
    lines.append("## Findings & Recommended Actions")
    if not findings:
        lines.append("No issues were detected by the automated checks.")
        lines.append("")
        lines.append("**Recommended action:** Proceed with normal human review and merge checks (tests, CI, dependency audit).")
    else:
        lines.append("")
        lines.append("| Severity | Category | File | Issue | Recommended action |")
        lines.append("|---|---|---|---|---|")
        for f in findings:
            file = f.get("file") or "-"
            # escape pipes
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
            lines.append("- No critical/high blockers. Address medium/low items and re-run review for a clean pass.")

    lines.append("")
    lines.append("## How to resubmit")
    lines.append("1. Apply the recommended actions above.")
    lines.append("2. Push your fixes to the same GitHub PR/branch.")
    lines.append("3. In the app, open this review and click **Resubmit / Re-run review** to scan the latest commit.")
    lines.append("4. When the review passes (no critical/high issues, score >= 80), a verified seal is issued.")
    lines.append("")
    lines.append("## Verification")
    lines.append("If a seal was issued, its authenticity can be verified on the app's Verify page using the Seal ID or the verification link embedded in the seal. The seal image alone is not proof; verification requires the signed seal record held by the app.")
    lines.append("")
    lines.append("---")
    lines.append("_This automated review assists with security checks but does not guarantee the absence of vulnerabilities._")
    return "\n".join(lines) + "\n"
