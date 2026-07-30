"""GitHub ecosystem monitor — read-only digest of recent PR/release/commit activity across a
configured list of repos (e.g. Monad ecosystem projects).

Read-only by design: no write scopes are requested, no mutating GitHub calls are made.
Classified RiskClass.READ (see coworker/risk.py) — never requires approval.

Auth: expects a `GITHUB_TOKEN` env var (fine-grained PAT, read-only on target repos/orgs).
Falls back to unauthenticated requests (60 req/hour) if unset, which is enough for testing
against a couple of repos but not for a real scheduled digest across many.
"""

from __future__ import annotations

import os
from datetime import datetime, timedelta, timezone
from typing import Any, Optional

import aisuite as ai
import requests

_API = "https://api.github.com"
_DEFAULT_TIMEOUT = 15

_SCHEMA = {
    "type": "function",
    "function": {
        "name": "github_ecosystem_digest",
        "description": (
            "Fetch recent activity (pull requests, releases, and commits) across a configured "
            "list of GitHub repos and return a structured summary. Read-only — makes no "
            "mutating GitHub calls. Use this to build ecosystem monitoring digests."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "repos": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": (
                        "List of 'owner/repo' strings to check, e.g. "
                        "['category-labs/monad', 'kuru-labs/kuru-sdk']. If omitted, falls back "
                        "to the GITHUB_ECOSYSTEM_REPOS env var (comma-separated)."
                    ),
                },
                "since_hours": {
                    "type": "integer",
                    "description": "How far back to look, in hours (default 24, max 168).",
                },
            },
        },
    },
}


def _headers() -> dict[str, str]:
    token = os.environ.get("GITHUB_TOKEN")
    headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return headers


def _resolve_repos(repos: Optional[list[str]]) -> list[str]:
    if repos:
        return repos
    env = os.environ.get("GITHUB_ECOSYSTEM_REPOS", "")
    return [r.strip() for r in env.split(",") if r.strip()]


def _get(path: str, params: Optional[dict[str, Any]] = None) -> Any:
    resp = requests.get(f"{_API}{path}", headers=_headers(), params=params, timeout=_DEFAULT_TIMEOUT)
    if resp.status_code == 404:
        return None
    if resp.status_code == 403 and "rate limit" in resp.text.lower():
        raise RuntimeError(
            "GitHub rate limit hit — set GITHUB_TOKEN for a higher limit (5000/hr vs 60/hr)."
        )
    resp.raise_for_status()
    return resp.json()


def _repo_activity(repo: str, since_iso: str) -> dict[str, Any]:
    prs = _get(f"/repos/{repo}/pulls", {"state": "all", "sort": "updated", "direction": "desc", "per_page": 20}) or []
    recent_prs = [
        {
            "number": p["number"],
            "title": p["title"],
            "state": p["state"],
            "merged": p.get("merged_at") is not None,
            "updated_at": p["updated_at"],
            "url": p["html_url"],
        }
        for p in prs
        if p.get("updated_at", "") >= since_iso
    ]

    releases = _get(f"/repos/{repo}/releases", {"per_page": 10}) or []
    recent_releases = [
        {
            "tag": r["tag_name"],
            "name": r.get("name") or r["tag_name"],
            "published_at": r.get("published_at"),
            "url": r["html_url"],
        }
        for r in releases
        if (r.get("published_at") or "") >= since_iso
    ]

    commits = _get(f"/repos/{repo}/commits", {"since": since_iso, "per_page": 30}) or []
    recent_commits = [
        {
            "sha": c["sha"][:7],
            "message": c["commit"]["message"].splitlines()[0][:120],
            "author": (c.get("author") or {}).get("login") or c["commit"]["author"]["name"],
            "date": c["commit"]["author"]["date"],
            "url": c["html_url"],
        }
        for c in commits
    ]

    return {
        "repo": repo,
        "pull_requests": recent_prs,
        "releases": recent_releases,
        "commits": recent_commits,
        "activity_count": len(recent_prs) + len(recent_releases) + len(recent_commits),
    }


def github_ecosystem_tools() -> list:
    def github_ecosystem_digest(
        repos: Optional[list[str]] = None, since_hours: int = 24
    ) -> dict[str, Any]:
        hours = min(max(since_hours or 24, 1), 168)
        since_iso = (datetime.now(timezone.utc) - timedelta(hours=hours)).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        )
        target_repos = _resolve_repos(repos)
        if not target_repos:
            return {
                "error": (
                    "No repos configured. Pass `repos`, or set GITHUB_ECOSYSTEM_REPOS "
                    "(comma-separated 'owner/repo' list)."
                )
            }

        results = []
        errors = []
        for repo in target_repos:
            try:
                results.append(_repo_activity(repo, since_iso))
            except Exception as exc:  # noqa: BLE001 — surface per-repo failure, don't abort the batch
                errors.append({"repo": repo, "error": str(exc)})

        return {
            "since": since_iso,
            "repos_checked": len(target_repos),
            "results": results,
            "errors": errors,
            "total_activity": sum(r["activity_count"] for r in results),
        }

    github_ecosystem_digest.__name__ = "github_ecosystem_digest"
    github_ecosystem_digest.__doc__ = _SCHEMA["function"]["description"]
    github_ecosystem_digest.__aisuite_tool_metadata__ = ai.ToolMetadata(
        name="github_ecosystem_digest",
        category="web3",
        risk_level="low",
        capabilities=["read"],
        requires_approval=False,
    )
    github_ecosystem_digest.__coworker_schema__ = _SCHEMA
    return [github_ecosystem_digest]
