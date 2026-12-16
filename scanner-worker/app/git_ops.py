"""Safe shallow git cloning, repository size/file limits, and cleanup."""

import base64
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
from urllib.parse import urlparse


_OWNER_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$")
_REPO_RE = re.compile(r"^[A-Za-z0-9_.-]{1,100}$")

SUPPORTED_EXTENSIONS = {".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}
DEPENDENCY_FILES = {
    "requirements.txt",
    "requirements-dev.txt",
    "poetry.lock",
    "Pipfile.lock",
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "package.json",
}


class RepoValidationError(ValueError):
    pass


class RepoLimitExceededError(ValueError):
    pass


def validate_github_repo_url(raw_url: str) -> tuple[str, str, str]:
    """Validate and normalize a github.com repository URL.

    Returns (owner, repo, canonical_https_url). Rejects SSRF vectors,
    credentials in URL, query strings, fragments, and non-github hosts.
    """
    cleaned = raw_url.strip()
    if not cleaned or any(ch.isspace() for ch in cleaned):
        raise RepoValidationError("Repository URL must not be empty or contain whitespace")

    parsed = urlparse(cleaned)
    if parsed.scheme.lower() != "https":
        raise RepoValidationError("Only https://github.com repository URLs are allowed")
    if parsed.hostname is None or parsed.hostname.lower() != "github.com":
        raise RepoValidationError("Only github.com links are accepted")
    if parsed.port not in (None, 443):
        raise RepoValidationError("Unexpected port in repository URL")
    if parsed.username or parsed.password:
        raise RepoValidationError("Credentials in repository URL are not allowed")
    if parsed.query or parsed.fragment or parsed.params:
        raise RepoValidationError("Query strings and fragments are not allowed in repository URLs")

    parts = [p for p in parsed.path.split("/") if p]
    if len(parts) != 2:
        raise RepoValidationError("URL must match https://github.com/<owner>/<repo>")

    owner, repo = parts
    if repo.endswith(".git"):
        repo = repo[:-4]

    if ".." in owner or ".." in repo or not _OWNER_RE.match(owner) or not _REPO_RE.match(repo):
        raise RepoValidationError("Invalid GitHub owner or repository name")

    return owner, repo, f"https://github.com/{owner}/{repo}.git"


def enforce_repo_limits(repo_dir: Path, max_size_mb: int, max_file_count: int) -> dict:
    """Count non-.git files and total size, enforcing strict scanner bounds."""
    total_bytes = 0
    file_count = 0
    supported_count = 0
    max_bytes = max_size_mb * 1024 * 1024

    for path in repo_dir.rglob("*"):
        if ".git" in path.parts:
            continue
        if path.is_symlink():
            raise RepoLimitExceededError("Symlinks are prohibited inside scanned repository workspace")
        if path.is_file():
            file_count += 1
            if file_count > max_file_count:
                raise RepoLimitExceededError(
                    f"Repository exceeds max file count ({max_file_count} files)"
                )
            total_bytes += path.stat().st_size
            if total_bytes > max_bytes:
                raise RepoLimitExceededError(
                    f"Repository exceeds max size limit ({max_size_mb} MB)"
                )
            if path.suffix.lower() in SUPPORTED_EXTENSIONS or path.name in DEPENDENCY_FILES:
                supported_count += 1

    return {
        "file_count": file_count,
        "supported_file_count": supported_count,
        "total_bytes": total_bytes,
    }


def shallow_clone_repo(
    canonical_url: str,
    github_token: str | None = None,
    timeout_seconds: int = 60,
    max_size_mb: int = 50,
    max_file_count: int = 2000,
) -> tuple[Path, str, dict]:
    """Shallow clone a repository into a fresh temp directory.

    Caller MUST delete the returned directory in a finally block.
    """
    owner, repo, validated_url = validate_github_repo_url(canonical_url)
    parent_dir = Path(tempfile.mkdtemp(prefix="codedoctor_scan_"))
    clone_dir = parent_dir / f"{owner}_{repo}"

    cmd = [
        "git",
        "clone",
        "--depth",
        "1",
        "--single-branch",
        "--no-tags",
        "-c",
        "core.symlinks=false",
        "-c",
        "http.followRedirects=false",
    ]
    if github_token:
        basic = base64.b64encode(f"x-access-token:{github_token}".encode("utf-8")).decode("ascii")
        cmd.extend(["-c", f"http.https://github.com/.extraheader=Authorization: Basic {basic}"])

    cmd.extend(["--", validated_url, str(clone_dir)])

    import os
    env = {"PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"), "GIT_TERMINAL_PROMPT": "0"}
    for proxy_var in ("HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY", "https_proxy", "http_proxy", "no_proxy"):
        if proxy_var in os.environ:
            env[proxy_var] = os.environ[proxy_var]

    try:
        proc = subprocess.run(
            cmd,
            shell=False,
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
            env=env,
        )
        if proc.returncode != 0:
            raise RuntimeError("Failed to clone repository from GitHub")

        rev_proc = subprocess.run(
            ["git", "-C", str(clone_dir), "rev-parse", "HEAD"],
            shell=False,
            capture_output=True,
            text=True,
            timeout=10,
            env=env,
        )
        commit_sha = rev_proc.stdout.strip() if rev_proc.returncode == 0 else "unknown"
        stats = enforce_repo_limits(clone_dir, max_size_mb=max_size_mb, max_file_count=max_file_count)
        return parent_dir, commit_sha, stats
    except Exception:
        shutil.rmtree(parent_dir, ignore_errors=True)
        raise


def cleanup_clone_dir(parent_dir: Path | None) -> None:
    if parent_dir and parent_dir.exists():
        shutil.rmtree(parent_dir, ignore_errors=True)
