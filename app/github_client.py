import re
from typing import Any, Dict, List, Optional, Tuple
import httpx
from .config import GITHUB_TOKEN

GITHUB_API = "https://api.github.com"


class GitHubError(Exception):
    pass


def _raise_for_github_error(r: httpx.Response, context: str = "GitHub API error") -> None:
    msg = r.text[:300]
    lower = msg.lower()
    if r.status_code == 403 and "rate limit" in lower:
        raise GitHubError(
            "GitHub API rate limit exceeded. Add a GITHUB_TOKEN env var on the server (GitHub personal access token) for higher limits, then retry."
        )
    if r.status_code == 404:
        raise GitHubError("GitHub resource not found (or the repo/PR is private and GITHUB_TOKEN is not configured).")
    raise GitHubError(f"{context}: {r.status_code} {msg}")


def _headers() -> Dict[str, str]:
    h = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "ai-code-review-app",
    }
    if GITHUB_TOKEN:
        h["Authorization"] = f"Bearer {GITHUB_TOKEN}"
    return h


def parse_github_input(repo_url: str, pr_number: Optional[int] = None) -> Tuple[str, str, Optional[int]]:
    """Accepts:
    - https://github.com/owner/repo
    - https://github.com/owner/repo/pull/123
    - owner/repo
    Returns (owner, repo, pr_number).
    """
    s = repo_url.strip()
    m = re.match(r"^https?://github\.com/([^/]+)/([^/#?]+)(?:/pull/(\d+))?", s)
    if m:
        owner, repo = m.group(1), m.group(2).removesuffix(".git")
        pr = int(m.group(3)) if m.group(3) else pr_number
        return owner, repo, pr
    m = re.match(r"^([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)$", s)
    if m:
        return m.group(1), m.group(2).removesuffix(".git"), pr_number
    raise GitHubError("Invalid GitHub repo URL. Use https://github.com/owner/repo or owner/repo.")


async def fetch_pr(owner: str, repo: str, pr_number: int) -> Dict[str, Any]:
    url = f"{GITHUB_API}/repos/{owner}/{repo}/pulls/{pr_number}"
    async with httpx.AsyncClient(timeout=30) as client:
        r = await client.get(url, headers=_headers())
        if r.status_code >= 400:
            _raise_for_github_error(r, "GitHub API error fetching pull request")
        return r.json()


async def fetch_pr_files(owner: str, repo: str, pr_number: int) -> List[Dict[str, Any]]:
    files: List[Dict[str, Any]] = []
    page = 1
    async with httpx.AsyncClient(timeout=30) as client:
        while True:
            url = f"{GITHUB_API}/repos/{owner}/{repo}/pulls/{pr_number}/files"
            r = await client.get(url, headers=_headers(), params={"per_page": 100, "page": page})
            if r.status_code >= 400:
                _raise_for_github_error(r, "GitHub API error fetching PR files")
            batch = r.json()
            if not batch:
                break
            files.extend(batch)
            if len(batch) < 100:
                break
            page += 1
            if page > 10:  # safety cap (1000 files)
                break
    return files


async def fetch_repo(owner: str, repo: str) -> Dict[str, Any]:
    url = f"{GITHUB_API}/repos/{owner}/{repo}"
    async with httpx.AsyncClient(timeout=30) as client:
        r = await client.get(url, headers=_headers())
        if r.status_code >= 400:
            _raise_for_github_error(r, "GitHub API error fetching repository")
        return r.json()


async def fetch_compare(owner: str, repo: str, base: str, head: str) -> Dict[str, Any]:
    # Used for non-PR mode: compare default branch head with itself is meaningless;
    # instead we fetch recent commit via repo and tree; but compare is handy when ref given.
    url = f"{GITHUB_API}/repos/{owner}/{repo}/compare/{base}...{head}"
    async with httpx.AsyncClient(timeout=30) as client:
        r = await client.get(url, headers=_headers())
        if r.status_code >= 400:
            _raise_for_github_error(r, "GitHub compare error")
        return r.json()


async def fetch_latest_commit_sha(owner: str, repo: str, ref: Optional[str] = None) -> str:
    repo_info = await fetch_repo(owner, repo)
    branch = ref or repo_info.get("default_branch") or "main"
    url = f"{GITHUB_API}/repos/{owner}/{repo}/commits/{branch}"
    async with httpx.AsyncClient(timeout=30) as client:
        r = await client.get(url, headers=_headers())
        if r.status_code >= 400:
            _raise_for_github_error(r, f"Could not resolve ref '{branch}'")
        data = r.json()
        return data["sha"]


async def fetch_commit_files(owner: str, repo: str, sha: str) -> List[Dict[str, Any]]:
    url = f"{GITHUB_API}/repos/{owner}/{repo}/commits/{sha}"
    async with httpx.AsyncClient(timeout=30) as client:
        r = await client.get(url, headers=_headers())
        if r.status_code >= 400:
            _raise_for_github_error(r, "GitHub API error fetching commit")
        data = r.json()
        return data.get("files", [])


async def fetch_file_text(owner: str, repo: str, path: str, ref: str, max_bytes: int = 120000) -> Dict[str, Any]:
    """Fetch a file's text content at ref via GitHub contents API. Returns metadata; text may be None when skipped."""
    url = f"{GITHUB_API}/repos/{owner}/{repo}/contents/{path.lstrip('/') }"
    async with httpx.AsyncClient(timeout=30) as client:
        r = await client.get(url, headers=_headers(), params={"ref": ref})
        if r.status_code >= 400:
            return {"path": path, "skipped": True, "reason": f"http_{r.status_code}"}
        data = r.json()
    if not isinstance(data, dict) or data.get("type") != "file":
        return {"path": path, "skipped": True, "reason": "not_a_file"}
    size = int(data.get("size") or 0)
    if size > max_bytes:
        return {"path": path, "skipped": True, "reason": "too_large", "size": size}
    content = data.get("content") or ""
    encoding = data.get("encoding") or ""
    if encoding == "base64":
        import base64
        try:
            raw = base64.b64decode(content, validate=False)
        except Exception:
            return {"path": path, "skipped": True, "reason": "base64_decode_error", "size": size}
        # skip likely binary
        if b"" in raw[:4096]:
            return {"path": path, "skipped": True, "reason": "binary", "size": size}
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            try:
                text = raw.decode("latin-1")
            except Exception:
                return {"path": path, "skipped": True, "reason": "decode_error", "size": size}
        return {"path": path, "skipped": False, "reason": None, "size": size, "text": text}
    # fallback for plain content
    if isinstance(content, str) and content:
        if len(content.encode("utf-8", errors="ignore")) > max_bytes:
            return {"path": path, "skipped": True, "reason": "too_large", "size": size}
        return {"path": path, "skipped": False, "reason": None, "size": size, "text": content}
    return {"path": path, "skipped": True, "reason": "no_content", "size": size}
