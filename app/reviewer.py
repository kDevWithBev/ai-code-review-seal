import re
from dataclasses import dataclass, asdict
from typing import Any, Dict, List, Optional
import httpx
from .config import LLM_API_BASE, LLM_API_KEY, LLM_MODEL


SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


@dataclass
class Finding:
    severity: str
    category: str
    file: Optional[str]
    line: Optional[str]
    message: str
    recommendation: str


def _add(findings: List[Finding], **kw):
    findings.append(Finding(**kw))


SECRET_PATTERNS = [
    (r"AKIA[0-9A-Z]{16}", "Possible AWS access key committed"),
    (r"-----BEGIN (?:RSA|EC|OPENSSH|DSA) PRIVATE KEY-----", "Private key committed"),
    # value must look like a secret literal (no spaces/quotes-concat), not code constructing a string
    (r"(?i)(?:api[_-]?key|secret|password|access[_-]?token|auth[_-]?token)\s*[:=]\s*['\"][A-Za-z0-9_\-./+=]{8,}['\"]", "Hardcoded secret or credential"),
    (r"(?i)bearer\s+[A-Za-z0-9_\-.]{16,}", "Hardcoded bearer token"),
    (r"ghp_[A-Za-z0-9]{20,}", "GitHub token committed"),
    (r"sk-[A-Za-z0-9]{20,}", "API secret key committed"),
]

DANGEROUS_PATTERNS = [
    (r"\beval\s*\(", "Use of eval() can lead to code execution"),
    (r"\bexec\s*\(", "Use of exec() can lead to code execution"),
    (r"subprocess\.(Popen|call|run)\([^\n]*shell\s*=\s*True", "shell=True can enable command injection"),
    (r"os\.system\s*\(", "os.system can enable command injection"),
    (r"pickle\.loads?\s*\(", "Untrusted pickle deserialization is unsafe"),
    (r"yaml\.load\s*\([^\n]*\)", "yaml.load without SafeLoader can execute code"),
    (r"\binnerHTML\s*=", "Direct innerHTML assignment can enable XSS"),
    (r"dangerouslySetInnerHTML", "dangerouslySetInnerHTML can enable XSS if not sanitized"),
    (r"(?i)SELECT\s+.+\s+FROM\s+.+\+|f\"SELECT|\"SELECT .*\"\s*\+", "Possible SQL string concatenation"),
    (r"verify\s*=\s*False", "TLS verification disabled"),
    (r"rejectUnauthorized\s*:\s*false", "TLS verification disabled"),
    (r"(?i)allow_origins\s*=\s*\[\s*['\"]\*['\"]\s*\]|AllowAllOrigins", "Overly permissive CORS policy"),
    (r"DEBUG\s*=\s*True", "Debug mode enabled (may leak sensitive info)"),
    (r"\b0\.0\.0\.0\b", "Service bound to all interfaces; confirm this is intended"),
]

QUALITY_PATTERNS = [
    (r"(?m)^\s*TODO\b", "TODO left in code"),
    (r"(?m)^\s*FIXME\b", "FIXME left in code"),
    (r"except\s*:\s*(#.*)?$", "Bare except swallows errors"),
    (r"console\.log\(", "Debug console.log left in code"),
]


def _scan_patch(patch: str, filename: str) -> List[Finding]:
    findings: List[Finding] = []
    if not patch:
        return findings
    added_lines = []
    for line in patch.splitlines():
        if line.startswith("+") and not line.startswith("+++"):
            added_lines.append(line[1:])
    added = "\n".join(added_lines)
    if not added.strip():
        return findings

    # The reviewer's own pattern definitions contain example signatures; don't flag them as live secrets/sinks.
    is_self = filename.endswith("app/reviewer.py")

    for pattern, msg in SECRET_PATTERNS:
        for m in re.finditer(pattern, added):
            if is_self:
                continue
            snippet = m.group(0)
            masked = snippet[:6] + "..." if len(snippet) > 10 else "***"
            _add(findings, severity="critical", category="secrets", file=filename, line=None,
                 message=f"{msg}: `{masked}`",
                 recommendation="Remove the secret from code/history, rotate it immediately, and load it from a secret manager or environment variable.")
    for pattern, msg in DANGEROUS_PATTERNS:
        if re.search(pattern, added):
            if is_self:
                continue
            sev = "high"
            if "SQL" in msg or "command injection" in msg or "deserialization" in msg or "XSS" in msg:
                sev = "critical"
            if "Debug mode" in msg or "0.0.0.0" in msg or "CORS" in msg:
                sev = "medium"
            # Binding to 0.0.0.0 is expected inside containers/hosting platforms.
            if "all interfaces" in msg.lower():
                base = filename.rsplit("/", 1)[-1]
                if base in ("Dockerfile", "render.yaml", "render.yml", "README.md"):
                    sev = "info"
            _add(findings, severity=sev, category="security", file=filename, line=None,
                 message=msg,
                 recommendation=_recommendation_for(msg))
    for pattern, msg in QUALITY_PATTERNS:
        if re.search(pattern, added):
            _add(findings, severity="low", category="quality", file=filename, line=None,
                 message=msg,
                 recommendation="Resolve before merging or document why it is safe to keep.")
    # Large file / large change heuristic
    if len(added_lines) > 500:
        _add(findings, severity="medium", category="maintainability", file=filename, line=None,
             message=f"Large added change ({len(added_lines)} lines) in a single file.",
             recommendation="Consider splitting into smaller, reviewable units and adding tests for new behavior.")
    return findings


def _recommendation_for(msg: str) -> str:
    m = msg.lower()
    if "eval" in m or "exec" in m:
        return "Avoid dynamic code execution. Use safe parsers/dispatch maps and validate inputs."
    if "command injection" in m or "os.system" in m:
        return "Use argument lists (no shell), validate/allowlist inputs, and avoid passing user data to shells."
    if "pickle" in m:
        return "Never unpickle untrusted data. Use JSON or a safe schema-validated format."
    if "yaml.load" in m:
        return "Use yaml.safe_load (or SafeLoader) for untrusted YAML."
    if "xss" in m or "innerhtml" in m:
        return "Avoid raw HTML injection. Use safe text APIs or sanitize with a trusted sanitizer."
    if "sql" in m:
        return "Use parameterized queries / ORM bindings; never concatenate untrusted input into SQL."
    if "tls verification" in m:
        return "Enable certificate verification and configure trusted CAs."
    if "cors" in m:
        return "Restrict allowed origins/methods/headers to known trusted values."
    if "debug mode" in m:
        return "Disable debug in production and gate it behind an explicit environment flag."
    if "0.0.0.0" in m:
        return "Bind to localhost unless external exposure is required; enforce auth and network controls."
    return "Review and remediate following secure coding best practices."


def heuristic_review(files: List[Dict[str, Any]]) -> Dict[str, Any]:
    findings: List[Finding] = []
    total_additions = 0
    total_deletions = 0
    scanned = 0

    for f in files:
        filename = f.get("filename") or f.get("file") or "(unknown)"
        status = f.get("status", "modified")
        patch = f.get("patch") or ""
        total_additions += int(f.get("additions") or 0)
        total_deletions += int(f.get("deletions") or 0)
        scanned += 1

        # skip obvious binaries/large non-patch files
        if not patch and status != "removed":
            # no patch available (binary or too large) - note it
            if int(f.get("changes") or 0) > 0:
                _add(findings, severity="info", category="coverage", file=filename, line=None,
                     message="Patch not available from GitHub API (binary or large file); not statically scanned.",
                     recommendation="Ensure this file is reviewed manually, especially if it contains secrets or security-sensitive logic.")
            continue

        findings.extend(_scan_patch(patch, filename))

        # dependency/lockfile hints
        lower = filename.lower()
        if lower.endswith(("package-lock.json", "pnpm-lock.yaml", "yarn.lock", "poetry.lock", "cargo.lock", "go.sum")):
            _add(findings, severity="info", category="supply-chain", file=filename, line=None,
                 message="Dependency lockfile changed.",
                 recommendation="Confirm dependency changes are intended and run vulnerability/audit checks (npm audit/pip-audit/cargo audit).")
        if lower in ("package.json", "requirements.txt", "pyproject.toml", "cargo.toml", "go.mod"):
            _add(findings, severity="info", category="supply-chain", file=filename, line=None,
                 message="Dependency manifest changed.",
                 recommendation="Pin versions where appropriate and verify new packages are trusted and maintained.")

    # dedupe similar findings
    seen = set()
    deduped: List[Finding] = []
    for fnd in findings:
        key = (fnd.severity, fnd.category, fnd.file, fnd.message)
        if key in seen:
            continue
        seen.add(key)
        deduped.append(fnd)

    deduped.sort(key=lambda x: (SEVERITY_ORDER.get(x.severity, 9), x.category, x.file or ""))

    # scoring
    score = 100
    penalties = {"critical": 25, "high": 12, "medium": 5, "low": 2, "info": 0}
    for fnd in deduped:
        score -= penalties.get(fnd.severity, 0)
    score = max(0, min(100, score))

    has_blocker = any(f.severity in ("critical", "high") for f in deduped)
    passed = (not has_blocker) and score >= 80

    if not deduped:
        summary = "No security or quality issues detected by automated checks. Manual review is still recommended."
    else:
        counts = {}
        for fnd in deduped:
            counts[fnd.severity] = counts.get(fnd.severity, 0) + 1
        parts = [f"{k}={counts[k]}" for k in ["critical", "high", "medium", "low", "info"] if k in counts]
        summary = f"Automated review found {len(deduped)} finding(s): {', '.join(parts)}."

    return {
        "passed": passed,
        "score": score,
        "summary": summary,
        "findings": [asdict(f) for f in deduped],
        "stats": {
            "files_scanned": scanned,
            "additions": total_additions,
            "deletions": total_deletions,
            "engine": "heuristic-v1",
        },
    }


async def llm_review(files: List[Dict[str, Any]], heuristic: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Optional: refine with an OpenAI-compatible model. Returns None if not configured or fails."""
    if not LLM_API_KEY:
        return None

    # Build a compact prompt payload (limit size)
    chunks = []
    total = 0
    for f in files[:40]:
        name = f.get("filename")
        patch = f.get("patch") or ""
        if not patch:
            continue
        snippet = patch[:4000]
        block = f"FILE: {name}\n{snippet}\n"
        if total + len(block) > 30000:
            break
        chunks.append(block)
        total += len(block)

    if not chunks:
        return None

    system = (
        "You are a strict application security code reviewer. "
        "Given diff patches, return JSON ONLY with keys: summary (string), findings (array). "
        "Each finding: severity (critical|high|medium|low|info), category, file, line (string|null), "
        "message, recommendation. Focus on real security issues, secrets, auth, injection, XSS, SSRF, "
        "path traversal, insecure crypto, deserialization, misconfig. Do not invent files."
    )
    user = (
        "Review these GitHub diff patches. Also consider these heuristic findings and avoid duplicates:\n"
        f"{heuristic['findings'][:20]}\n\nPATCHES:\n" + "\n---\n".join(chunks)
    )

    try:
        async with httpx.AsyncClient(timeout=60) as client:
            r = await client.post(
                f"{LLM_API_BASE.rstrip('/')}/chat/completions",
                headers={"Authorization": f"Bearer {LLM_API_KEY}", "Content-Type": "application/json"},
                json={
                    "model": LLM_MODEL,
                    "temperature": 0.1,
                    "response_format": {"type": "json_object"},
                    "messages": [
                        {"role": "system", "content": system},
                        {"role": "user", "content": user},
                    ],
                },
            )
            if r.status_code >= 400:
                return None
            data = r.json()
            content = data["choices"][0]["message"]["content"]
    except Exception:
        return None

    # Parse JSON content
    import json
    try:
        parsed = json.loads(content)
        if not isinstance(parsed.get("findings"), list):
            return None
        # normalize
        out = []
        for it in parsed["findings"]:
            sev = str(it.get("severity", "info")).lower()
            if sev not in SEVERITY_ORDER:
                sev = "info"
            out.append({
                "severity": sev,
                "category": str(it.get("category", "security"))[:40],
                "file": it.get("file"),
                "line": (str(it.get("line")) if it.get("line") is not None else None),
                "message": str(it.get("message", "")).strip()[:500],
                "recommendation": str(it.get("recommendation", "")).strip()[:800],
            })
        return {"summary": str(parsed.get("summary", "")).strip()[:1000], "findings": out}
    except Exception:
        return None


def merge_reviews(heuristic: Dict[str, Any], llm: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    if not llm:
        return heuristic
    # merge findings with dedupe
    combined = list(heuristic["findings"])
    seen = set((f["severity"], f.get("file"), f["message"]) for f in combined)
    for f in llm.get("findings", []):
        key = (f.get("severity"), f.get("file"), f.get("message"))
        if key in seen or not f.get("message"):
            continue
        seen.add(key)
        combined.append(f)
    # recompute score
    score = 100
    penalties = {"critical": 25, "high": 12, "medium": 5, "low": 2, "info": 0}
    for f in combined:
        score -= penalties.get(f.get("severity"), 0)
    score = max(0, min(100, score))
    has_blocker = any(f.get("severity") in ("critical", "high") for f in combined)
    passed = (not has_blocker) and score >= 80
    summary = llm.get("summary") or heuristic["summary"]
    # add note about engine
    combined.sort(key=lambda x: (SEVERITY_ORDER.get(x.get("severity", "info"), 9), x.get("file") or ""))
    out = dict(heuristic)
    out.update({
        "passed": passed,
        "score": score,
        "summary": summary,
        "findings": combined,
        "stats": {**heuristic.get("stats", {}), "engine": "heuristic+llm"},
    })
    return out
