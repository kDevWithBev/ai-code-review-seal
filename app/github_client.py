import re
from typing import Any, Dict, List, Optional, Tuple
import httpx
from .config import GITHUB_TOKEN

GITHUB_API = "https://api.github.com"


class GitHubError(Exception):
    pass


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
        if r.status_code == 404:
            raise GitHubError("Pull request not found (or repo is private without token).")
        if r.status_code >= 400:
            raise GitHubError(f"GitHub API error: {r.status_code} {r.text[:200]}")
        return r.json()


async def fetch_pr_files(owner: str, repo: str, pr_number: int) -> List[Dict[str, Any]]:
    files: List[Dict[str, Any]] = []
    page = 1
    async with httpx.AsyncClient(timeout=30) as client:
        while True:
            url = f"{GITHUB_API}/repos/{owner}/{repo}/pulls/{pr_number}/files"
            r = await client.get(url, headers=_headers(), params={"per_page": 100, "page": page})
            if r.status_code >= 400:
                raise GitHubError(f"GitHub API error fetching files: {r.status_code} {r.text[:200]}")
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
        if r.status_code == 404:
            raise GitHubError("Repository not found (or private without token).")
        if r.status_code >= 400:
            raise GitHubError(f"GitHub API error: {r.status_code} {r.text[:200]}")
        return r.json()


async def fetch_compare(owner: str, repo: str, base: str, head: str) -> Dict[str, Any]:
    # Used for non-PR mode: compare default branch head with itself is meaningless;
    # instead we fetch recent commit via repo and tree; but compare is handy when ref given.
    url = f"{GITHUB_API}/repos/{owner}/{repo}/compare/{base}...{head}"
    async with httpx.AsyncClient(timeout=30) as client:
        r = await client.get(url, headers=_headers())
        if r.status_code >= 400:
            raise GitHubError(f"GitHub compare error: {r.status_code} {r.text[:200]}")
        return r.json()


async def fetch_latest_commit_sha(owner: str, repo: str, ref: Optional[str] = None) -> str:
    repo_info = await fetch_repo(owner, repo)
    branch = ref or repo_info.get("default_branch") or "main"
    url = f"{GITHUB_API}/repos/{owner}/{repo}/commits/{branch}"
    async with httpx.AsyncClient(timeout=30) as client:
        r = await client.get(url, headers=_headers())
        if r.status_code >= 400:
            raise GitHubError(f"Could not resolve ref '{branch}': {r.status_code} {r.text[:200]}")
        data = r.json()
        return data["sha"]


async def fetch_commit_files(owner: str, repo: str, sha: str) -> List[Dict[str, Any]]:
    url = f"{GITHUB_API}/repos/{owner}/{repo}/commits/{sha}"
    async with httpx.AsyncClient(timeout=30) as client:
        r = await client.get(url, headers=_headers())
        if r.status_code >= 400:
            raise GitHubError(f"GitHub API error fetching commit: {r.status_code} {r.text[:200]}")
        data = r.json()
        return data.get("files", [])
