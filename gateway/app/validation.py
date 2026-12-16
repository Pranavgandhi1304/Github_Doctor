"""Strict input validation against SSRF, command injection, and malformed identifiers."""

import re
from urllib.parse import urlparse
from fastapi import HTTPException, status


_OWNER_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$")
_REPO_RE = re.compile(r"^[A-Za-z0-9_.-]{1,100}$")
_UUID_OR_ID_RE = re.compile(r"^[A-Za-z0-9_-]{4,64}$")


def parse_and_validate_github_url(raw_url: str) -> tuple[str, str, str]:
    """Validate a repository link, allowing only https://github.com/<owner>/<repo>."""
    cleaned = (raw_url or "").strip()
    if not cleaned or len(cleaned) > 300 or any(ch.isspace() for ch in cleaned):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Please provide a valid https://github.com/owner/repo link",
        )

    parsed = urlparse(cleaned)
    if parsed.scheme.lower() != "https":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Only https://github.com links are supported",
        )
    if parsed.hostname is None or parsed.hostname.lower() != "github.com":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Only github.com repository URLs are allowed",
        )
    if parsed.port not in (None, 443):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid port in URL")
    if parsed.username or parsed.password or parsed.query or parsed.fragment or parsed.params:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Repository URL must not include credentials, query parameters, or fragments",
        )

    parts = [p for p in parsed.path.split("/") if p]
    if len(parts) != 2:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Repository URL must be in the format https://github.com/<owner>/<repo>",
        )

    owner, repo = parts
    if repo.endswith(".git"):
        repo = repo[:-4]

    if ".." in owner or ".." in repo or not _OWNER_RE.match(owner) or not _REPO_RE.match(repo):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid GitHub repository owner or name",
        )

    return owner, repo, f"https://github.com/{owner}/{repo}"


def validate_github_username(username: str) -> str:
    cleaned = (username or "").strip()
    if not _OWNER_RE.match(cleaned):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid GitHub username")
    return cleaned


def validate_resource_id(value: str, label: str = "id") -> str:
    if not _UUID_OR_ID_RE.match(value or ""):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=f"Invalid {label}")
    return value
