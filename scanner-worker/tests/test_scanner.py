"""Tests for scanner-worker: URL validation, limits, secret redaction, and result merging."""

import pytest

from app.git_ops import (
    RepoLimitExceededError,
    RepoValidationError,
    enforce_repo_limits,
    validate_github_repo_url,
)
from app.merger import merge_and_redact_findings
from app.redaction import redact_secrets


def test_github_url_validation_blocks_ssrf_and_injection():
    owner, repo, canonical = validate_github_repo_url("https://github.com/octocat/Hello-World")
    assert owner == "octocat"
    assert repo == "Hello-World"
    assert canonical == "https://github.com/octocat/Hello-World.git"

    bad_urls = [
        "http://github.com/octocat/repo",
        "https://gitlab.com/octocat/repo",
        "https://127.0.0.1/octocat/repo",
        "https://user:pass@github.com/octocat/repo",
        "https://github.com/octocat/repo?evil=1",
        "https://github.com/octocat/repo#frag",
        "https://github.com/octocat/../etc",
        "https://github.com/octocat/repo;rm -rf /",
        "file:///etc/passwd",
    ]
    for bad in bad_urls:
        with pytest.raises(RepoValidationError):
            validate_github_repo_url(bad)


def test_repo_size_and_file_count_limits(tmp_path):
    for i in range(5):
        (tmp_path / f"file_{i}.py").write_text("print('ok')\n", encoding="utf-8")

    stats = enforce_repo_limits(tmp_path, max_size_mb=1, max_file_count=10)
    assert stats["file_count"] == 5

    with pytest.raises(RepoLimitExceededError):
        enforce_repo_limits(tmp_path, max_size_mb=1, max_file_count=3)

    (tmp_path / "huge.bin").write_bytes(b"A" * (2 * 1024 * 1024))
    with pytest.raises(RepoLimitExceededError):
        enforce_repo_limits(tmp_path, max_size_mb=1, max_file_count=20)


def test_secret_redaction_strips_all_known_tokens():
    sample = """
    AWS = "AKIAIOSFODNN7EXAMPLE1"
    GH = "ghp_1234567890abcdefghijklmnopqr"
    STRIPE = "sk_live_51AbCdEfGhIjKlMnOpQr"
    DB = "postgresql://admin:MySuperSecretPass@db.internal:5432/prod"
    """
    redacted, previews = redact_secrets(sample)
    assert "AKIAIOSFODNN7EXAMPLE1" not in redacted
    assert "ghp_1234567890abcdefghijklmnopqr" not in redacted
    assert "sk_live_51AbCdEfGhIjKlMnOpQr" not in redacted
    assert "MySuperSecretPass" not in redacted
    assert len(previews) >= 4


def test_merge_and_deduplicate_findings():
    raw = [
        {
            "scanner": "semgrep",
            "rule_id": "python.hardcoded-secret-assignment",
            "file_path": "app/config.py",
            "start_line": 10,
            "end_line": 10,
            "snippet": 'API_KEY = "sk_live_1234567890abcdef"',
            "message": "Hardcoded API_KEY",
            "raw_severity": "high",
            "category": "hardcoded_secret",
            "is_security": True,
            "cwe": "CWE-798",
        },
        {
            "scanner": "gitleaks",
            "rule_id": "stripe-access-token",
            "file_path": "app/config.py",
            "start_line": 11,
            "end_line": 11,
            "snippet": 'API_KEY = "sk_live_1234567890abcdef"',
            "raw_secret": "sk_live_1234567890abcdef",
            "message": "Stripe secret found",
            "raw_severity": "critical",
            "category": "hardcoded_secret",
            "is_security": True,
            "cwe": "CWE-798",
        },
        {
            "scanner": "osv-scanner",
            "rule_id": "GHSA-1234",
            "file_path": "requirements.txt",
            "start_line": 1,
            "end_line": 1,
            "snippet": "flask==0.12.0",
            "message": "Vulnerable Flask version",
            "raw_severity": "high",
            "category": "vulnerable_dependency",
            "is_security": True,
            "cwe": "CWE-1104",
        },
    ]

    merged = merge_and_redact_findings(raw)
    assert len(merged) == 2
    secret_finding = merged[0]
    assert secret_finding["severity"] == "critical"
    assert set(secret_finding["scanners"]) == {"semgrep", "gitleaks"}
    assert "sk_live_1234567890abcdef" not in secret_finding["snippet"]
    assert "[REDACTED_SECRET]" in secret_finding["snippet"]
    assert secret_finding["redacted_secret_preview"] is not None
