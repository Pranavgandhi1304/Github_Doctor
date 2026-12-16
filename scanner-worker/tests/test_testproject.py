"""Tests for test-project, Semgrep rule validation, and loud Semgrep error handling."""

from pathlib import Path
import shutil

import pytest

from app.merger import merge_and_redact_findings
from app.redaction import redact_secrets
from app.scanners import (
    ScannerExecutionError,
    run_gitleaks,
    run_osv_scanner,
    run_semgrep,
    validate_semgrep_rules,
)

TEST_PROJECT_DIR = Path(__file__).resolve().parents[2] / "test-project"
RULES_DIR = Path(__file__).resolve().parents[1] / "rules"
GITLEAKS_CFG = Path(__file__).resolve().parents[1] / "gitleaks.toml"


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


def test_test_project_exists_and_secrets_redact_cleanly():
    assert TEST_PROJECT_DIR.is_dir()
    auth_cfg = (TEST_PROJECT_DIR / "python_app" / "auth_config.py").read_text(encoding="utf-8")
    redacted, previews = redact_secrets(auth_cfg)
    assert "AKIAIOSFODNN7EXAMPLE" not in redacted
    assert "ghp_FakeTestTokenForCodeDoctor12345678" not in redacted
    assert "hardcoded-student-demo-secret-key-value" not in redacted
    assert "demo_password_never_commit_this" not in redacted
    assert len(previews) >= 4


def test_test_project_live_semgrep_and_installed_scanners():
    raw = run_semgrep(TEST_PROJECT_DIR, RULES_DIR)
    if shutil.which("gitleaks"):
        raw.extend(run_gitleaks(TEST_PROJECT_DIR, GITLEAKS_CFG))
    if shutil.which("osv-scanner"):
        raw.extend(run_osv_scanner(TEST_PROJECT_DIR))

    merged = merge_and_redact_findings(raw)
    # 9 of the 10 planted issues are Python/JS/TS code & hardcoded secrets targeted by Semgrep rules
    assert len(merged) >= 8
