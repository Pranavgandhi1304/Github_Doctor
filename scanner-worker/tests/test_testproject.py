"""Tests for test-project, rule validation, offline OSV checks, and loud scanner errors."""

import asyncio
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import shutil
import subprocess
import zipfile

import pytest

from app.config import Settings
from app.merger import merge_and_redact_findings
from app.redaction import redact_secrets
from app.scanners import (
    ScannerExecutionError,
    run_gitleaks,
    run_osv_scanner,
    run_semgrep,
    validate_osv_db,
    validate_semgrep_rules,
)
from app.service_auth import generate_ed25519_keypair_b64
from app.worker import process_scan_job

TEST_PROJECT_DIR = Path(
    os.environ.get("TEST_PROJECT_DIR", str(Path(__file__).resolve().parents[2] / "test-project"))
)
RULES_DIR = Path(__file__).resolve().parents[1] / "rules"
GITLEAKS_CFG = Path(__file__).resolve().parents[1] / "gitleaks.toml"
REQUIRE_ALL_SCANNERS = os.environ.get("REQUIRE_ALL_SCANNERS", "0") == "1"


def _resolve_osv_db_dir() -> Path | None:
    env_dir = os.environ.get("OSV_DB_DIR") or os.environ.get("OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY")
    if env_dir:
        return Path(env_dir)
    default_cache = Path("/app/rules_cache/osv")
    if default_cache.exists():
        return default_cache
    return None


def _make_fake_osv_db(base: Path, updated_at: datetime | None = None, corrupt: bool = False) -> Path:
    db_dir = base / "osv"
    for eco in ("PyPI", "npm"):
        zip_path = db_dir / "osv-scanner" / eco / "all.zip"
        zip_path.parent.mkdir(parents=True, exist_ok=True)
        if corrupt:
            zip_path.write_bytes(b"not-a-valid-zip")
        else:
            with zipfile.ZipFile(zip_path, "w") as zf:
                zf.writestr("TEST-0001.json", json.dumps({"id": "TEST-0001"}))
    ts = updated_at or datetime.now(timezone.utc)
    (db_dir / "metadata.json").write_text(
        json.dumps({"schema_version": 1, "updated_at": ts.isoformat()}),
        encoding="utf-8",
    )
    return db_dir


def test_all_semgrep_rule_files_load_with_zero_errors():
    rule_files = validate_semgrep_rules(RULES_DIR)
    assert len(rule_files) >= 2


def test_run_semgrep_fails_loudly_on_bad_rule(tmp_path):
    bad_rules = tmp_path / "bad_rules"
    bad_rules.mkdir()
    (bad_rules / "broken.yaml").write_text(
        "rules:\n  - id: broken.rule\n    pattern: '<<<invalid syntax>>>'\n    languages: [javascript]\n    severity: ERROR\n    message: bad\n",
        encoding="utf-8",
    )
    target = tmp_path / "code"
    target.mkdir()
    (target / "a.js").write_text("console.log(1);\n", encoding="utf-8")

    with pytest.raises(ScannerExecutionError):
        run_semgrep(target, bad_rules)


def test_run_gitleaks_fails_loudly_on_missing_binary_error_or_bad_json(tmp_path, monkeypatch):
    target = tmp_path / "src"
    target.mkdir()
    (target / "a.py").write_text("x = 1\n", encoding="utf-8")

    # Missing binary
    monkeypatch.setattr(shutil, "which", lambda _name: None)
    with pytest.raises(ScannerExecutionError, match="not installed"):
        run_gitleaks(target, GITLEAKS_CFG)

    # Non-zero exit code
    monkeypatch.setattr(shutil, "which", lambda _name: "/usr/local/bin/gitleaks")

    def fake_nonzero(cmd, **_kwargs):
        return subprocess.CompletedProcess(cmd, 2, "", "config parse error")

    monkeypatch.setattr(subprocess, "run", fake_nonzero)
    with pytest.raises(ScannerExecutionError, match="exited with code 2"):
        run_gitleaks(target, GITLEAKS_CFG)

    # Invalid JSON in report file
    def fake_bad_json(cmd, **_kwargs):
        report_idx = cmd.index("--report-path") + 1
        Path(cmd[report_idx]).write_text("{not valid json", encoding="utf-8")
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(subprocess, "run", fake_bad_json)
    with pytest.raises(ScannerExecutionError, match="invalid JSON"):
        run_gitleaks(target, GITLEAKS_CFG)

    # Non-list JSON payload
    def fake_non_list(cmd, **_kwargs):
        report_idx = cmd.index("--report-path") + 1
        Path(cmd[report_idx]).write_text("{}", encoding="utf-8")
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(subprocess, "run", fake_non_list)
    with pytest.raises(ScannerExecutionError, match="must be a list"):
        run_gitleaks(target, GITLEAKS_CFG)


def test_validate_and_run_osv_scanner_fail_loudly(tmp_path, monkeypatch):
    target = tmp_path / "src"
    target.mkdir()
    (target / "requirements.txt").write_text("Flask==0.12.0\n", encoding="utf-8")

    # Missing DB directory
    with pytest.raises(ScannerExecutionError, match="missing"):
        validate_osv_db(tmp_path / "does_not_exist")

    # Corrupt zip archive
    corrupt_db = _make_fake_osv_db(tmp_path / "corrupt", corrupt=True)
    with pytest.raises(ScannerExecutionError, match="corrupt"):
        validate_osv_db(corrupt_db)

    # Outdated DB
    old_db = _make_fake_osv_db(tmp_path / "old", updated_at=datetime.now(timezone.utc) - timedelta(days=10))
    with pytest.raises(ScannerExecutionError, match="outdated"):
        validate_osv_db(old_db, max_age_days=7)

    # Missing ecosystem archive
    partial_db = _make_fake_osv_db(tmp_path / "partial")
    (partial_db / "osv-scanner" / "npm" / "all.zip").unlink()
    with pytest.raises(ScannerExecutionError, match="npm"):
        validate_osv_db(partial_db)

    # Valid DB for subprocess error tests
    valid_db = _make_fake_osv_db(tmp_path / "valid")

    # Missing binary
    monkeypatch.setattr(shutil, "which", lambda _name: None)
    with pytest.raises(ScannerExecutionError, match="not installed"):
        run_osv_scanner(target, osv_db_dir=valid_db)

    monkeypatch.setattr(shutil, "which", lambda _name: "/usr/local/bin/osv-scanner")

    # Error exit code 127
    def fake_exit_127(cmd, **_kwargs):
        return subprocess.CompletedProcess(cmd, 127, "", "failed to load local db")

    monkeypatch.setattr(subprocess, "run", fake_exit_127)
    with pytest.raises(ScannerExecutionError, match="exited with code 127"):
        run_osv_scanner(target, osv_db_dir=valid_db)

    # Invalid JSON stdout
    def fake_bad_json(cmd, **_kwargs):
        return subprocess.CompletedProcess(cmd, 0, "not-json", "")

    monkeypatch.setattr(subprocess, "run", fake_bad_json)
    with pytest.raises(ScannerExecutionError, match="invalid JSON"):
        run_osv_scanner(target, osv_db_dir=valid_db)

    # Offline flags are passed & proxy vars are stripped
    captured: dict = {}

    def fake_ok_empty(cmd, **kwargs):
        captured["cmd"] = cmd
        captured["env"] = kwargs["env"]
        return subprocess.CompletedProcess(cmd, 128, "", "No package sources found, --help for usage information.")

    monkeypatch.setenv("HTTPS_PROXY", "http://egress-proxy:3128")
    monkeypatch.setattr(subprocess, "run", fake_ok_empty)
    assert run_osv_scanner(target, osv_db_dir=valid_db) == []
    assert "--experimental-offline" in captured["cmd"]
    assert "--experimental-offline-vulnerabilities" in captured["cmd"]
    assert "HTTPS_PROXY" not in captured["env"]
    assert captured["env"]["OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY"] == str(valid_db)


def test_worker_reports_dependency_scan_unavailable_on_osv_failure(tmp_path, monkeypatch):
    async def _run():
        sc_priv, _ = generate_ed25519_keypair_b64()
        _, gw_pub = generate_ed25519_keypair_b64()
        _, rp_pub = generate_ed25519_keypair_b64()
        settings = Settings(
            redis_url="memory://",
            service_private_key=sc_priv,
            gateway_public_key=gw_pub,
            report_service_public_key=rp_pub,
            rules_dir=str(RULES_DIR),
            gitleaks_config=str(GITLEAKS_CFG),
            osv_db_dir=str(tmp_path / "missing_osv_db"),
        )

        clone_dir = tmp_path / "clone"
        repo_dir = clone_dir / "owner_repo"
        repo_dir.mkdir(parents=True)
        (repo_dir / "app.py").write_text("eval(x)\n", encoding="utf-8")

        posts: list[tuple[str, dict]] = []

        async def fake_post(url, audience, private_key, payload, timeout=15.0):
            posts.append((url, payload))
            if url.endswith("/findings"):
                return {"findings": []}
            return {"ok": True}

        import app.worker as worker_mod

        monkeypatch.setattr(worker_mod, "_post_internal", fake_post)
        monkeypatch.setattr(
            worker_mod,
            "shallow_clone_repo",
            lambda *_args, **_kwargs: (clone_dir, "deadbeef", {"file_count": 1}),
        )
        monkeypatch.setattr(
            worker_mod,
            "run_semgrep",
            lambda *_args, **_kwargs: [
                {
                    "scanner": "semgrep",
                    "rule_id": "python.code-eval-exec",
                    "file_path": "app.py",
                    "start_line": 1,
                    "end_line": 1,
                    "snippet": "eval(x)",
                    "message": "eval risk",
                    "raw_severity": "high",
                    "category": "code_injection",
                    "is_security": True,
                    "cwe": "CWE-95",
                }
            ],
        )
        monkeypatch.setattr(worker_mod, "run_gitleaks", lambda *_args, **_kwargs: [])

        def fake_osv_fail(*_args, **_kwargs):
            raise ScannerExecutionError("OSV offline database is outdated")

        monkeypatch.setattr(worker_mod, "run_osv_scanner", fake_osv_fail)

        await process_scan_job(
            {
                "scan_id": "scan-osv-down",
                "user_id": "u1",
                "repo_url": "https://github.com/owner/repo",
                "repo_full_name": "owner/repo",
            },
            settings,
        )

        findings_post = next(payload for url, payload in posts if url.endswith("/findings"))
        assert findings_post["dependency_scan_status"] == "unavailable"
        assert "outdated" in findings_post["dependency_scan_error"]
        assert len(findings_post["findings"]) == 1

    asyncio.run(_run())


def test_test_project_exists_and_secrets_redact_cleanly():
    if not TEST_PROJECT_DIR.is_dir():
        if REQUIRE_ALL_SCANNERS:
            pytest.fail(f"test-project directory missing at {TEST_PROJECT_DIR}")
        pytest.skip(f"test-project directory not mounted at {TEST_PROJECT_DIR}")
    auth_cfg = (TEST_PROJECT_DIR / "python_app" / "auth_config.py").read_text(encoding="utf-8")
    redacted, previews = redact_secrets(auth_cfg)
    assert "AKIAIOSFODNN7EXAMPLE" not in redacted
    assert "ghp_FakeTestTokenForCodeDoctor12345678" not in redacted
    assert "hardcoded-student-demo-secret-key-value" not in redacted
    assert "demo_password_never_commit_this" not in redacted
    assert len(previews) >= 4


def test_osv_scanner_reports_three_vulnerable_packages_in_test_project():
    if not TEST_PROJECT_DIR.is_dir():
        if REQUIRE_ALL_SCANNERS:
            pytest.fail(f"test-project directory missing at {TEST_PROJECT_DIR}")
        pytest.skip(f"test-project directory not mounted at {TEST_PROJECT_DIR}")

    osv_bin = shutil.which("osv-scanner")
    osv_db_dir = _resolve_osv_db_dir()
    if not osv_bin or osv_db_dir is None:
        msg = f"osv-scanner binary ({bool(osv_bin)}) or offline DB ({osv_db_dir}) not available"
        if REQUIRE_ALL_SCANNERS:
            pytest.fail(msg)
        pytest.skip(msg)

    findings = run_osv_scanner(TEST_PROJECT_DIR, osv_db_dir=osv_db_dir)
    reported_text = "\n".join(f"{f['snippet']} {f['message']}".lower() for f in findings)
    for expected_pkg in ("flask", "pyyaml", "lodash"):
        assert expected_pkg in reported_text, (
            f"Expected vulnerable package '{expected_pkg}' in OSV findings, got: {reported_text[:500]}"
        )


def test_test_project_live_semgrep_and_installed_scanners():
    if not TEST_PROJECT_DIR.is_dir():
        if REQUIRE_ALL_SCANNERS:
            pytest.fail(f"test-project directory missing at {TEST_PROJECT_DIR}")
        pytest.skip(f"test-project directory not mounted at {TEST_PROJECT_DIR}")

    raw = run_semgrep(TEST_PROJECT_DIR, RULES_DIR)
    ran_gitleaks = False
    ran_osv = False

    if shutil.which("gitleaks"):
        raw.extend(run_gitleaks(TEST_PROJECT_DIR, GITLEAKS_CFG))
        ran_gitleaks = True
    elif REQUIRE_ALL_SCANNERS:
        pytest.fail("Gitleaks is required (REQUIRE_ALL_SCANNERS=1) but not installed")

    osv_db_dir = _resolve_osv_db_dir()
    if shutil.which("osv-scanner") and osv_db_dir is not None:
        raw.extend(run_osv_scanner(TEST_PROJECT_DIR, osv_db_dir=osv_db_dir))
        ran_osv = True
    elif REQUIRE_ALL_SCANNERS:
        pytest.fail("OSV-Scanner and offline DB are required (REQUIRE_ALL_SCANNERS=1)")

    merged = merge_and_redact_findings(raw)
    if ran_gitleaks and ran_osv:
        assert len(merged) >= 10
    else:
        assert len(merged) >= 8
