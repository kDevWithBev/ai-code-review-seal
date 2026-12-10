import json
import math
import os
import re
import uuid
from dataclasses import dataclass, asdict
from typing import Any, Dict, List, Optional, Tuple
import httpx
from .config import (
    LLM_API_BASE,
    LLM_API_KEY,
    LLM_MODEL,
    LLM_PRIMARY,
    LLM_FALLBACK,
    LLM_INPUT_COST_PER_1M,
    LLM_OUTPUT_COST_PER_1M,
    LLM_ESTIMATED_OUTPUT_TOKENS,
    LLM_SERVICE_MARKUP_PERCENT,
    LLM_MIN_CHARGE_USD,
    OPENROUTER_SITE_URL,
    OPENROUTER_APP_NAME,
)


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


# Secret patterns focus on high-confidence literals.
SECRET_PATTERNS = [
    (r"AKIA[0-9A-Z]{16}", "Possible AWS access key committed", "critical"),
    (r"-----BEGIN (?:RSA|EC|OPENSSH|DSA) PRIVATE KEY-----", "Private key committed", "critical"),
    (r"(?i)(?:api[_-]?key|secret|password|access[_-]?token|auth[_-]?token)\s*[:=]\s*['\"](?!<|YOUR_|REPLACE_|CHANGEME|EXAMPLE|DUMMY|TEST)[A-Za-z0-9_\-./+=]{10,}['\"]", "Hardcoded secret or credential", "critical"),
    (r"(?i)bearer\s+[A-Za-z0-9_\-.]{20,}", "Hardcoded bearer token", "critical"),
    (r"ghp_[A-Za-z0-9]{20,}", "GitHub token committed", "critical"),
    (r"github_pat_[A-Za-z0-9_]{20,}", "GitHub token committed", "critical"),
    (r"xox[baprs]-[A-Za-z0-9-]{10,}", "Slack token committed", "critical"),
    (r"sk_live_[A-Za-z0-9]{16,}", "Stripe live secret key committed", "critical"),
    (r"sk-[A-Za-z0-9]{20,}", "API secret key committed", "high"),
]

# (pattern, message, severity, categories-to-skip)
DANGEROUS_PATTERNS = [
    (r"\beval\s*\(", "Use of eval() can lead to code execution", "high", set()),
    (r"\bexec\s*\(", "Use of exec() can lead to code execution", "high", set()),
    (r"subprocess\.(Popen|call|run)\([^\n]*shell\s*=\s*True", "shell=True can enable command injection", "critical", set()),
    (r"os\.system\s*\(", "os.system can enable command injection", "critical", set()),
    (r"child_process\.exec\s*\(", "child_process.exec can enable command injection", "high", set()),
    (r"pickle\.loads?\s*\(", "Untrusted pickle deserialization is unsafe", "critical", set()),
    (r"yaml\.load\s*\((?![^\n]*Loader\s*=\s*(?:yaml\.)?SafeLoader)", "yaml.load without SafeLoader can execute code", "high", set()),
    (r"\binnerHTML\s*=", "Direct innerHTML assignment can enable XSS", "high", {"docs"}),
    (r"dangerouslySetInnerHTML", "dangerouslySetInnerHTML can enable XSS if not sanitized", "high", {"docs"}),
    (r"(?i)(?:cursor\.execute\(\s*f[\"']|execute\(\s*f[\"'].*(SELECT|INSERT|UPDATE|DELETE))", "Possible SQL injection via string formatting", "critical", set()),
    (r"(?i)(?:SELECT\s+.+\s+FROM\s+.+\+|\"SELECT .*\"\s*\+)", "Possible SQL string concatenation", "high", set()),
    (r"verify\s*=\s*False", "TLS verification disabled", "high", set()),
    (r"rejectUnauthorized\s*:\s*false", "TLS verification disabled", "high", set()),
    (r"(?i)allow_origins\s*=\s*\[\s*['\"]\*['\"]\s*\]|AllowAllOrigins", "Overly permissive CORS policy", "medium", set()),
    (r"\bDEBUG\s*=\s*True\b", "Debug mode enabled (may leak sensitive info)", "medium", {"docs"}),
    (r"\b0\.0\.0\.0\b", "Service bound to all interfaces; confirm this is intended", "medium", {"docs"}),
    (r"(?i)md5\(|sha1\(", "Weak hash algorithm (MD5/SHA1) — avoid for security-sensitive use", "low", set()),
]

QUALITY_PATTERNS = [
    (r"(?m)^\s*(TODO|FIXME)\b", "TODO/FIXME left in code", "low"),
    (r"(?m)^\s*except\s*:\s*(#.*)?$", "Bare except swallows errors", "low"),
    (r"console\.log\(", "Debug console.log left in code", "info"),
    (r"(?m)^\s*debugger;?\s*$", "Debugger statement left in code", "low"),
]


DOC_EXTS = {".md", ".mdx", ".rst", ".txt", ".adoc"}
LOCKFILES = {
    "package-lock.json", "pnpm-lock.yaml", "yarn.lock", "poetry.lock", "cargo.lock", "go.sum",
    "uv.lock", "composer.lock", "gemfile.lock",
}
MANIFESTS = {"package.json", "requirements.txt", "pyproject.toml", "cargo.toml", "go.mod", "gemfile", "composer.json"}
CONFIG_EXTS = {".yml", ".yaml", ".toml", ".json", ".ini", ".env", ".conf"}
CODE_EXTS = {
    ".py", ".js", ".ts", ".tsx", ".jsx", ".go", ".rs", ".rb", ".php", ".java", ".kt", ".swift",
    ".c", ".cc", ".cpp", ".h", ".cs", ".sh", ".sql", ".vue", ".svelte",
}


def _ext(filename: str) -> str:
    m = re.search(r"(\.[A-Za-z0-9]+)$", filename or "")
    return m.group(1).lower() if m else ""


def _is_doc(filename: str) -> bool:
    return _ext(filename) in DOC_EXTS


def _is_code(filename: str) -> bool:
    return _ext(filename) in CODE_EXTS


def _is_config(filename: str) -> bool:
    return _ext(filename) in CONFIG_EXTS or (filename or "").lower().endswith("dockerfile") or (filename or "").rsplit("/", 1)[-1] == "Dockerfile"


def _recommendation_for(msg: str) -> str:
    m = msg.lower()
    if "eval" in m or "exec(" in m:
        return "Avoid dynamic code execution. Use safe parsers/dispatch maps and validate inputs."
    if "command injection" in m or "os.system" in m or "child_process.exec" in m:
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
    if "all interfaces" in m or "0.0.0.0" in m:
        return "Bind to localhost unless external exposure is required. In containers, ensure the platform/network controls exposure and auth is enforced."
    if "weak hash" in m:
        return "Use SHA-256+ for integrity and a password hashing function (Argon2/bcrypt/scrypt) for passwords."
    return "Review and remediate following secure coding best practices."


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

    # The reviewer's own pattern definitions contain example signatures; don't flag them as live issues.
    is_self = filename.endswith("app/reviewer.py")
    is_doc = _is_doc(filename)
    is_code = _is_code(filename)
    base = (filename or "").rsplit("/", 1)[-1].lower()

    # Secrets: scan everywhere (including docs/config) but skip self.
    for pattern, msg, sev in SECRET_PATTERNS:
        for m in re.finditer(pattern, added):
            if is_self:
                continue
            snippet = m.group(0)
            masked = snippet[:6] + "..." + snippet[-4:] if len(snippet) > 14 else "***"
            _add(findings, severity=sev, category="secrets", file=filename, line=None,
                 message=f"{msg}: `{masked}`",
                 recommendation="Remove the secret from code/history, rotate it immediately, and load it from a secret manager or environment variable.")

    # Dangerous code patterns: scan code/config files; for docs only scan a small high-signal subset.
    for pattern, msg, sev, skip in DANGEROUS_PATTERNS:
        if is_self:
            continue
        if is_doc and "docs" in skip:
            continue
        # For docs, only keep very high-signal patterns (secrets handled above). Skip noisy code-pattern matches.
        if is_doc and msg not in ("TLS verification disabled",):
            continue
        if not (is_code or _is_config(filename) or base in ("dockerfile",)):
            # unknown extension: still scan for a few criticals
            if sev not in ("critical",):
                continue
        if re.search(pattern, added):
            use_sev = sev
            # Binding to 0.0.0.0 is expected inside containers/hosting platforms.
            if "all interfaces" in msg.lower():
                if base in ("dockerfile", "render.yaml", "render.yml", "readme.md", "fly.toml"):
                    use_sev = "info"
                else:
                    use_sev = "medium"
            _add(findings, severity=use_sev, category="security", file=filename, line=None,
                 message=msg,
                 recommendation=_recommendation_for(msg))

    # Quality patterns only for code files.
    if is_code:
        for pattern, msg, sev in QUALITY_PATTERNS:
            if re.search(pattern, added):
                _add(findings, severity=sev, category="quality", file=filename, line=None,
                     message=msg,
                     recommendation="Resolve before merging or document why it is safe to keep.")

    # Large change heuristic for code files only
    if is_code and len(added_lines) > 500:
        _add(findings, severity="medium", category="maintainability", file=filename, line=None,
             message=f"Large added change ({len(added_lines)} lines) in a single file.",
             recommendation="Consider splitting into smaller, reviewable units and adding tests for new behavior.")
    return findings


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

        if not patch and status != "removed":
            if int(f.get("changes") or 0) > 0:
                _add(findings, severity="info", category="coverage", file=filename, line=None,
                     message="Patch not available from GitHub API (binary or large file); not statically scanned.",
                     recommendation="Ensure this file is reviewed manually, especially if it contains secrets or security-sensitive logic.")
            continue

        findings.extend(_scan_patch(patch, filename))

        lower = (filename or "").lower()
        base = lower.rsplit("/", 1)[-1]
        if base in LOCKFILES:
            _add(findings, severity="info", category="supply-chain", file=filename, line=None,
                 message="Dependency lockfile changed.",
                 recommendation="Confirm dependency changes are intended and run vulnerability/audit checks (npm audit/pip-audit/cargo audit).")
        if base in MANIFESTS:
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
            "engine": "heuristic-v2",
        },
    }


def redact_sensitive_text(text: str) -> Tuple[str, int]:
    """Redact likely secrets before sending code to an LLM."""
    if not text:
        return text, 0
    redactions = 0
    out = text
    patterns = [
        r"AKIA[0-9A-Z]{16}",
        r"-----BEGIN (?:RSA|EC|OPENSSH|DSA) PRIVATE KEY-----[\s\S]*?-----END (?:RSA|EC|OPENSSH|DSA) PRIVATE KEY-----",
        r"ghp_[A-Za-z0-9]{20,}",
        r"github_pat_[A-Za-z0-9_]{20,}",
        r"xox[baprs]-[A-Za-z0-9-]{10,}",
        r"sk_live_[A-Za-z0-9]{16,}",
        r"sk-[A-Za-z0-9]{20,}",
        r"(?i)bearer\s+[A-Za-z0-9_\-.]{20,}",
    ]
    for pat in patterns:
        out, n = re.subn(pat, "[REDACTED_SECRET]", out)
        redactions += n
    # key/value secrets
    def _kv(m):
        nonlocal redactions
        redactions += 1
        return m.group(1) + "[REDACTED_SECRET]" + (m.group(3) or "")
    out = re.sub(r"(?i)(api[_-]?key|secret|password|access[_-]?token|auth[_-]?token|private[_-]?key\s*[:=]\s*)['\"]?([A-Za-z0-9_\-./+=]{10,})('?[\"']?)", _kv, out)
    return out, redactions


def _build_llm_patch_payload(files: List[Dict[str, Any]], max_files: int = 40, max_total_chars: int = 45000) -> Tuple[str, List[str], Dict[str, Any]]:
    chunks = []
    included = []
    total = 0
    redactions = 0
    full_files_used = 0
    for f in files[:max_files]:
        name = f.get("filename") or "(unknown)"
        patch = f.get("patch") or ""
        content = f.get("content_text") or ""
        if not patch and not content:
            continue
        parts = [f"FILE: {name}", f"STATUS: {f.get('status','modified')}", f"CHANGES: +{int(f.get('additions') or 0)}/-{int(f.get('deletions') or 0)}"]
        if patch:
            p = patch[:4000]
            p, n = redact_sensitive_text(p)
            redactions += n
            parts.append("DIFF:\n" + p)
        if content:
            # Include full changed file content when available (size capped) for better context.
            c = content[:8000]
            c, n = redact_sensitive_text(c)
            redactions += n
            parts.append("FULL_FILE_CONTEXT (possibly truncated):\n" + c)
            full_files_used += 1
        block = "\n".join(parts) + "\n"
        if total + len(block) > max_total_chars:
            break
        chunks.append(block)
        included.append(name)
        total += len(block)
    meta = {"redactions": redactions, "full_files_used": full_files_used, "payload_chars": total}
    return "\n---\n".join(chunks), included, meta


def estimate_llm_cost(files: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Estimate LLM review cost before running it. Heuristic token estimate (~4 chars/token)."""
    patch_text, included, ctx_meta = _build_llm_patch_payload(files)
    # Prompt overhead (instructions + schema) rough fixed cost.
    overhead_chars = 2200
    input_chars = overhead_chars + len(patch_text)
    est_input_tokens = max(1, math.ceil(input_chars / 4))
    est_output_tokens = LLM_ESTIMATED_OUTPUT_TOKENS
    input_cost = (est_input_tokens / 1_000_000) * LLM_INPUT_COST_PER_1M
    output_cost = (est_output_tokens / 1_000_000) * LLM_OUTPUT_COST_PER_1M
    raw = input_cost + output_cost
    markup = raw * (LLM_SERVICE_MARKUP_PERCENT / 100.0)
    total = max(LLM_MIN_CHARGE_USD, raw + markup)
    return {
        "model": LLM_MODEL,
        "files_considered": len(files),
        "files_included": len(included),
        "included_files": included[:20],
        "input_chars": input_chars,
        "estimated_input_tokens": est_input_tokens,
        "estimated_output_tokens": est_output_tokens,
        "estimated_api_cost_usd": round(raw, 6),
        "service_markup_percent": LLM_SERVICE_MARKUP_PERCENT,
        "estimated_total_usd": round(total, 2),
        "min_charge_usd": LLM_MIN_CHARGE_USD,
        "context_full_files": ctx_meta.get("full_files_used", 0),
        "redactions_before_llm": ctx_meta.get("redactions", 0),
        "note": "Estimate only. Actual cost depends on model pricing, diff size, and output length.",
    }


def _is_flovia_provider(provider: str, base: str) -> bool:
    return (provider or "").lower() == "flovia" or "api.flovia.dev" in (base or "").lower()


def _extract_openai_responses_text(data: Dict[str, Any]) -> str:
    texts = []
    for item in data.get("output", []) or []:
        if not isinstance(item, dict):
            continue
        for part in item.get("content", []) or []:
            if isinstance(part, dict) and part.get("type") == "output_text" and isinstance(part.get("text"), str):
                texts.append(part["text"])
    if texts:
        return "\n".join(texts).strip()
    ot = data.get("output_text")
    if isinstance(ot, str):
        return ot.strip()
    return ""


class LLMReviewError(Exception):
    pass


def _configured_providers() -> List[Dict[str, str]]:
    providers: List[Dict[str, str]] = []
    seen = set()
    for cfg in (LLM_PRIMARY, LLM_FALLBACK):
        if not cfg:
            continue
        name = cfg.get("provider")
        if not name or name in seen or not cfg.get("api_key"):
            continue
        seen.add(name)
        providers.append(cfg)
    return providers


async def _llm_review_with_provider(cfg: Dict[str, str], system: str, user: str) -> Dict[str, Any]:
    provider = cfg.get("provider") or "openai-compatible"
    api_key = cfg.get("api_key") or ""
    api_base = (cfg.get("api_base") or "").rstrip("/")
    model = cfg.get("model") or LLM_MODEL
    meta: Dict[str, Any] = {"provider": provider, "model": model, "endpoint": None}

    async with httpx.AsyncClient(timeout=120) as client:
        if _is_flovia_provider(provider, api_base):
            endpoint = f"{api_base}/openai/v1/responses"
            op_id = "op_review_" + uuid.uuid4().hex[:24]
            payload = {
                "model": model,
                "input": user,
                "instructions": system,
                "max_output_tokens": min(2000, max(200, LLM_ESTIMATED_OUTPUT_TOKENS)),
            }
            meta.update({"endpoint": endpoint, "operation_id": op_id})
            r = await client.post(
                endpoint,
                headers={
                    "Authorization": f"Bearer {api_key}",
                    "Content-Type": "application/json",
                    "Flovia-Operation-Id": op_id,
                },
                json=payload,
            )
            if r.status_code >= 400:
                detail = ""
                try:
                    err = r.json()
                    detail = err.get("error", {}).get("message") or err.get("detail") or err.get("message") or ""
                except Exception:
                    detail = (r.text or "")[:200]
                raise LLMReviewError(f"Flovia LLM request failed (HTTP {r.status_code}). {detail}".strip())
            data = r.json()
            meta.update({
                "response_id": data.get("id"),
                "status": data.get("status"),
                "generation_code": data.get("generation_code"),
                "created_at": data.get("created_at"),
            })
            content = _extract_openai_responses_text(data)
            if not content:
                status = data.get("status")
                gcode = data.get("generation_code") or data.get("error", {}).get("code")
                raise LLMReviewError(f"Flovia LLM response did not contain review text (status={status}, code={gcode}).")
        else:
            endpoint = f"{api_base}/chat/completions"
            meta.update({"endpoint": endpoint})
            headers = {"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"}
            # OpenRouter recommends these headers; harmless elsewhere.
            if "openrouter.ai" in api_base.lower() or provider.lower() == "openrouter":
                if OPENROUTER_SITE_URL:
                    headers["HTTP-Referer"] = OPENROUTER_SITE_URL
                if OPENROUTER_APP_NAME:
                    headers["X-Title"] = OPENROUTER_APP_NAME
            r = await client.post(
                endpoint,
                headers=headers,
                json={
                    "model": model,
                    "temperature": 0.1,
                    "response_format": {"type": "json_object"},
                    "messages": [
                        {"role": "system", "content": system},
                        {"role": "user", "content": user},
                    ],
                },
            )
            if r.status_code >= 400:
                detail = ""
                try:
                    err = r.json()
                    detail = err.get("error", {}).get("message") or err.get("detail") or err.get("message") or ""
                except Exception:
                    detail = (r.text or "")[:200]
                raise LLMReviewError(f"LLM request failed ({provider}, HTTP {r.status_code}). {detail}".strip())
            data = r.json()
            meta.update({"response_id": data.get("id"), "model": data.get("model") or model})
            content = (((data.get("choices") or [{}])[0]).get("message") or {}).get("content") or ""

    return {"content": content, "meta": meta}


def _dependency_findings(files: List[Dict[str, Any]]) -> List[Finding]:
    findings: List[Finding] = []
    for f in files:
        name = (f.get("filename") or "").lower()
        base = name.rsplit("/", 1)[-1]
        patch = f.get("patch") or ""
        content = f.get("content_text") or ""
        text = "\n".join([patch, content])
        if base in MANIFESTS or base in LOCKFILES:
            # Look for suspicious signals
            if re.search(r"(?i)(git\+http|http://|file:|\.tar\.gz|\.tgz)", patch):
                _add(findings, severity="medium", category="supply-chain", file=f.get("filename"), line=None,
                     message="Dependency source uses a URL/file/git reference; verify it is trusted and pinned.",
                     recommendation="Prefer pinned, trusted registry versions. Review the referenced source and pin to an immutable commit/hash.")
            if base == "package.json" and re.search(r'"(latest|\*|\^0\.|~0\.)"', patch):
                _add(findings, severity="low", category="supply-chain", file=f.get("filename"), line=None,
                     message="Package manifest may include loose/floating dependency versions.",
                     recommendation="Pin exact or vetted version ranges and use lockfiles. Review new packages for trust and maintenance.")
            if base == "requirements.txt" and re.search(r"(?m)^[+ ]?\s*[A-Za-z0-9_.-]+\s*(>=|~=)?\s*$", patch):
                _add(findings, severity="low", category="supply-chain", file=f.get("filename"), line=None,
                     message="Python dependency appears unpinned.",
                     recommendation="Pin dependency versions and scan with pip-audit/osv-scanner.")
            # High-signal risky npm packages (typosquatting/common abuse not covered, just risky install scripts note)
            if base == "package.json" and re.search(r'"(postinstall|preinstall|install)"\s*:', text):
                _add(findings, severity="medium", category="supply-chain", file=f.get("filename"), line=None,
                     message="Package scripts include install/postinstall hooks.",
                     recommendation="Ensure install scripts are necessary and safe. Install hooks are a common supply-chain attack vector.")
    return findings


async def osv_check_dependencies(files: List[Dict[str, Any]]) -> List[Finding]:
    """Best-effort OSV check for added dependencies in supported manifests."""
    findings: List[Finding] = []
    queries = []
    query_meta = []
    for f in files:
        name = (f.get("filename") or "")
        base = name.rsplit("/", 1)[-1].lower()
        patch = f.get("patch") or ""
        added = "\n".join(l[1:] for l in patch.splitlines() if l.startswith("+") and not l.startswith("+++"))
        if base == "requirements.txt":
            for m in re.finditer(r"(?m)^\s*([A-Za-z0-9_.-]+)==([A-Za-z0-9_.+-]+)\s*$", added):
                pkg, ver = m.group(1), m.group(2)
                queries.append({"package": {"name": pkg.lower(), "ecosystem": "PyPI"}, "version": ver})
                query_meta.append((name, "PyPI", pkg, ver))
        elif base == "package.json":
            # simple extraction from added lines in diff
            for m in re.finditer(r'"(@?[A-Za-z0-9_.\-/]+)"\s*:\s*"([0-9][^"\s]*)"', added):
                pkg, ver = m.group(1), m.group(2).lstrip("^~")
                if "/" in pkg and not pkg.startswith("@"):
                    continue
                queries.append({"package": {"name": pkg, "ecosystem": "npm"}, "version": ver})
                query_meta.append((name, "npm", pkg, ver))
        if len(queries) >= 25:
            break
    if not queries:
        return findings
    try:
        async with httpx.AsyncClient(timeout=20) as client:
            r = await client.post("https://api.osv.dev/v1/querybatch", json={"queries": queries})
            if r.status_code >= 400:
                return findings
            data = r.json()
    except Exception:
        return findings
    results = data.get("results") or []
    for (fname, eco, pkg, ver), res in zip(query_meta, results):
        vulns = (res or {}).get("vulns") or []
        if not vulns:
            continue
        ids = [v.get("id") for v in vulns[:3] if v.get("id")]
        sev = "high" if len(vulns) >= 1 else "medium"
        _add(findings, severity=sev, category="supply-chain", file=fname, line=None,
             message=f"Dependency {pkg}@{ver} ({eco}) has known vulnerability record(s): {', '.join(ids) or str(len(vulns)) + ' issue(s)'}",
             recommendation="Update to a patched version and review the advisory details before merging.")
    return findings


async def llm_review(files: List[Dict[str, Any]], heuristic: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Run LLM-assisted review. Tries primary provider, then optional fallback."""
    providers = _configured_providers()
    if not providers:
        return None

    patch_text, _included, ctx_meta = _build_llm_patch_payload(files)
    if not patch_text:
        return {"summary": "No reviewable diff text was available for LLM review.", "findings": [], "engine": "llm", "meta": {"context": ctx_meta}}

    system = (
        "You are a strict application security code reviewer for an independent third-party verifier. "
        "Review for user safety and typical real-world security issues. "
        "Use this checklist: secrets/credentials exposure, auth/access control, input validation, injection (SQL/command/template), "
        "XSS/unsafe HTML, SSRF/path traversal/file handling, insecure deserialization, crypto/TLS mistakes, dependency/supply-chain risk, "
        "dangerous config/debug/CORS, data leakage/logging, and unsafe web3/key/signing flows when relevant. "
        "Return JSON ONLY with keys: summary (string), risk_level (low|medium|high|critical), findings (array), checks_performed (array of strings), limitations (array of strings). "
        "Each finding: severity (critical|high|medium|low|info), category, file, line (string|null), message, evidence (string), exploit_scenario (string), recommendation, verification (string). "
        "Be evidence-based. Do not invent files/lines. If context is missing, say so in limitations or use info severity. "
        "Avoid false positives from scanner pattern definitions, docs/examples, or localhost/container binds unless exposure is clear."
    )
    user = (
        "Review this GitHub change for security issues. Prioritize user safety. "
        "Consider these heuristic findings (avoid duplicates, but keep if you can add evidence):\n"
        f"{json.dumps(heuristic.get('findings', [])[:30])}\n\n"
        "CODE CONTEXT (diffs + truncated full changed files where available; secrets may be redacted):\n"
        + patch_text
    )

    errors: List[str] = []
    result: Optional[Dict[str, Any]] = None
    for i, cfg in enumerate(providers):
        try:
            result = await _llm_review_with_provider(cfg, system, user)
            break
        except LLMReviewError as e:
            errors.append(str(e))
            if i == len(providers) - 1:
                if len(errors) == 1:
                    raise
                raise LLMReviewError("Primary LLM failed; fallback also failed. " + " | ".join(errors))
        except Exception as e:
            errors.append(f"LLM review failed ({cfg.get('provider')}): {e.__class__.__name__}")
            if i == len(providers) - 1:
                raise LLMReviewError("Primary LLM failed; fallback also failed. " + " | ".join(errors))

    assert result is not None
    content = result["content"]
    meta = result["meta"]
    meta["context"] = ctx_meta

    import json
    try:
        parsed = json.loads(content)
    except Exception as e:
        snippet = (content or "")[:300].replace("\n", " ")
        raise LLMReviewError(f"LLM returned non-JSON output ({e.__class__.__name__}). Response start: {snippet}")
    if not isinstance(parsed, dict) or not isinstance(parsed.get("findings"), list):
        snippet = (content or "")[:300].replace("\n", " ")
        raise LLMReviewError(f"LLM response missing required JSON fields (summary/findings). Response start: {snippet}")
    out = []
    for it in parsed.get("findings", []):
        if not isinstance(it, dict):
            continue
        sev = str(it.get("severity", "info")).lower()
        if sev not in SEVERITY_ORDER:
            sev = "info"
        msg = str(it.get("message", "")).strip()[:500]
        evidence = str(it.get("evidence", "")).strip()[:300]
        exploit = str(it.get("exploit_scenario", "")).strip()[:400]
        rec = str(it.get("recommendation", "")).strip()[:800]
        verification = str(it.get("verification", "")).strip()[:400]
        if evidence:
            msg = (msg + f" Evidence: {evidence}").strip()
        if exploit:
            rec = (rec + f" Exploit scenario: {exploit}").strip()
        if verification:
            rec = (rec + f" Verify fix: {verification}").strip()
        out.append({
            "severity": sev,
            "category": str(it.get("category", "security"))[:40],
            "file": it.get("file"),
            "line": (str(it.get("line")) if it.get("line") is not None else None),
            "message": msg,
            "recommendation": rec,
        })
    checks = parsed.get("checks_performed") if isinstance(parsed.get("checks_performed"), list) else []
    limitations = parsed.get("limitations") if isinstance(parsed.get("limitations"), list) else []
    return {
        "summary": str(parsed.get("summary", "LLM review completed.")).strip()[:1200],
        "risk_level": str(parsed.get("risk_level", "")).strip()[:20],
        "checks_performed": [str(x)[:120] for x in checks[:20]],
        "limitations": [str(x)[:200] for x in limitations[:20]],
        "findings": out,
        "engine": "llm",
        "meta": meta,
    }


def merge_reviews(heuristic: Dict[str, Any], llm: Optional[Dict[str, Any]], extra_findings: Optional[List[Dict[str, Any]]] = None) -> Dict[str, Any]:
    base = dict(heuristic)
    combined = list(heuristic.get("findings", []))
    seen = set((f.get("severity"), f.get("file"), f.get("message")) for f in combined)
    for f in (extra_findings or []):
        key = (f.get("severity"), f.get("file"), f.get("message"))
        if key in seen or not f.get("message"):
            continue
        seen.add(key)
        combined.append(f)
    if llm:
        for f in llm.get("findings", []):
            key = (f.get("severity"), f.get("file"), f.get("message"))
            if key in seen or not f.get("message"):
                continue
            seen.add(key)
            combined.append(f)
    score = 100
    penalties = {"critical": 25, "high": 12, "medium": 5, "low": 2, "info": 0}
    for f in combined:
        score -= penalties.get(f.get("severity"), 0)
    score = max(0, min(100, score))
    has_blocker = any(f.get("severity") in ("critical", "high") for f in combined)
    passed = (not has_blocker) and score >= 80
    summary = (llm or {}).get("summary") or heuristic.get("summary")
    combined.sort(key=lambda x: (SEVERITY_ORDER.get(x.get("severity", "info"), 9), x.get("file") or ""))
    out = dict(base)
    stats = dict(heuristic.get("stats", {}))
    if llm:
        stats["engine"] = "heuristic-v2+llm"
    if extra_findings:
        stats["extra_checks"] = len(extra_findings)
    out.update({
        "passed": passed,
        "score": score,
        "summary": summary,
        "findings": combined,
        "stats": stats,
    })
    if llm:
        out["llm_checks_performed"] = llm.get("checks_performed") or []
        out["llm_limitations"] = llm.get("limitations") or []
        out["llm_risk_level"] = llm.get("risk_level")
    return out
