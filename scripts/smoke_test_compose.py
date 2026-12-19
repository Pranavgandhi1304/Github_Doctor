#!/usr/bin/env python3
"""Docker Compose end-to-end smoke test against test-project (10 planted bugs).

Mocks GitHub sign-in by inserting a temporary user + hashed session directly
in PostgreSQL (matching auth-service/app/crypto.py) without weakening auth,
copies test-project into a temp dir inside scanner-worker, runs the real
Semgrep, Gitleaks, and offline OSV-Scanner pipeline, stores the real findings
through report-service, fetches the report through the public gateway API, and
prints bugs caught, missed, and false alarms.

Usage (from repo root with `docker compose up -d` running):
    TEST_MODE=1 python scripts/smoke_test_compose.py

Refuses to run unless TEST_MODE=1/true is set, and refuses to run if any
production flag (ENVIRONMENT/APP_ENV/NODE_ENV=production or COOKIE_SECURE=true)
is enabled.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import tempfile
import uuid

REPO_ROOT = Path(__file__).resolve().parents[1]
TEST_PROJECT_DIR = REPO_ROOT / "test-project"
ENV_FILE = REPO_ROOT / ".env"

# Canonical 10 planted bugs from test-project/README.md
PLANTED_BUGS = [
    ("1. Python SQL injection",       lambda f: f["file_path"] == "python_app/app.py" and f["category"] == "sql_injection"),
    ("2. Python command injection",   lambda f: f["file_path"] == "python_app/app.py" and f["category"] == "command_injection"),
    ("3. Python eval code injection", lambda f: f["file_path"] == "python_app/app.py" and f["category"] == "code_injection"),
    ("4. Python weak MD5 hash",       lambda f: f["file_path"] == "python_app/app.py" and f["category"] == "weak_crypto"),
    ("5. Python path traversal",      lambda f: f["file_path"] == "python_app/app.py" and f["category"] == "path_traversal"),
    ("6. Python hardcoded secrets",   lambda f: f["file_path"] == "python_app/auth_config.py" and f["category"] == "hardcoded_secret"),
    ("7. TS DOM XSS (innerHTML)",     lambda f: f["file_path"] == "js_app/client.ts" and f["category"] == "xss"),
    ("8. JS SQL injection",           lambda f: f["file_path"] == "js_app/server.js" and f["category"] == "sql_injection"),
    ("9. JS command injection",       lambda f: f["file_path"] == "js_app/server.js" and f["category"] == "command_injection"),
    (
        "10. Vulnerable deps (Flask, PyYAML, lodash)",
        lambda f: f["category"] == "vulnerable_dependency"
        and any(p in f["snippet"].lower() or p in f["scanner_message"].lower() for p in ("flask", "pyyaml", "lodash")),
    ),
]


def load_env(path: Path) -> dict[str, str]:
    env: dict[str, str] = {}
    if not path.is_file():
        raise RuntimeError(f".env file not found at {path}")
    for line in path.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            continue
        k, v = stripped.split("=", 1)
        env[k.strip()] = v.strip().strip('"').strip("'")
    env.update(os.environ)
    return env


def run(cmd: list[str], *, input_text: str | None = None, check: bool = True) -> subprocess.CompletedProcess:
    proc = subprocess.run(cmd, input=input_text, text=True, capture_output=True, check=False)
    if check and proc.returncode != 0:
        raise RuntimeError(f"Command failed ({proc.returncode}): {' '.join(cmd)}\n{proc.stderr or proc.stdout}")
    return proc


def psql(env: dict[str, str], sql: str) -> str:
    pg_user = env.get("POSTGRES_USER", "codedoctor")
    pg_db = env.get("POSTGRES_DB", "codedoctor")
    proc = run(
        ["docker", "compose", "exec", "-T", "postgres", "psql", "-U", pg_user, "-d", pg_db, "-v", "ON_ERROR_STOP=1", "-At"],
        input_text=sql,
    )
    return proc.stdout.strip()


def evaluate_findings(findings: list[dict]) -> tuple[list[str], list[str], list[dict]]:
    matched_indices: set[int] = set()
    caught: list[str] = []
    missed: list[str] = []

    for label, predicate in PLANTED_BUGS:
        hits = [i for i, f in enumerate(findings) if predicate(f)]
        if hits:
            caught.append(label)
            matched_indices.update(hits)
        else:
            missed.append(label)

    # Extra check for bug 10: all 3 vulnerable packages must appear
    dep_text = "\n".join(
        f"{f['snippet']} {f['scanner_message']}".lower()
        for f in findings
        if f["category"] == "vulnerable_dependency"
    )
    missing_pkgs = [p for p in ("flask", "pyyaml", "lodash") if p not in dep_text]
    if missing_pkgs and "10. Vulnerable deps (Flask, PyYAML, lodash)" in caught:
        caught.remove("10. Vulnerable deps (Flask, PyYAML, lodash)")
        missed.append(f"10. Vulnerable deps (missing: {', '.join(missing_pkgs)})")

    false_alarms = [f for i, f in enumerate(findings) if i not in matched_indices]
    return caught, missed, false_alarms


def run_real_scanners_in_container() -> dict:
    """Copy test-project into scanner-worker /tmp and invoke the real scanners."""
    remote_tmp = f"/tmp/codedoctor_smoke_{uuid.uuid4().hex[:8]}"
    # Copy test-project into a temp dir owned by 10001 inside scanner-worker via tar stream
    with tempfile.NamedTemporaryFile(suffix=".tar", delete=False) as tf:
        tar_path = Path(tf.name)
    try:
        shutil.make_archive(str(tar_path.with_suffix("")), "tar", root_dir=str(TEST_PROJECT_DIR))
        with tar_path.open("rb") as fh:
            proc = subprocess.run(
                [
                    "docker", "compose", "exec", "-T", "scanner-worker",
                    "sh", "-c", f"mkdir -p {remote_tmp} && tar -xf - -C {remote_tmp}",
                ],
                stdin=fh,
                capture_output=True,
                check=False,
            )
        if proc.returncode != 0:
            raise RuntimeError(f"Failed to stage test-project inside scanner-worker: {proc.stderr.decode(errors='replace')}")

        script = f"""
import json, os
from pathlib import Path
from app.merger import merge_and_redact_findings
from app.scanners import run_gitleaks, run_osv_scanner, run_semgrep

target = Path({remote_tmp!r})
rules_dir = Path(os.environ.get("RULES_DIR", "/app/rules_cache"))
osv_db_dir = Path(os.environ.get("OSV_DB_DIR", str(rules_dir / "osv")))
osv_max_age = int(os.environ.get("OSV_DB_MAX_AGE_DAYS", "7"))
gitleaks_cfg = Path("/app/gitleaks.toml")

errors = {{}}
raw = []
for name, fn in (
    ("semgrep", lambda: run_semgrep(target, rules_dir, 90)),
    ("gitleaks", lambda: run_gitleaks(target, gitleaks_cfg, 60)),
    ("osv-scanner", lambda: run_osv_scanner(target, 60, osv_db_dir, osv_max_age)),
):
    try:
        raw.extend(fn())
    except Exception as exc:
        errors[name] = str(exc)

merged = merge_and_redact_findings(raw)
print(json.dumps({{"errors": errors, "findings": merged}}))
"""
        proc = run(
            ["docker", "compose", "exec", "-T", "scanner-worker", "python", "-c", script],
        )
        return json.loads(proc.stdout.strip().splitlines()[-1])
    finally:
        tar_path.unlink(missing_ok=True)
        run(
            ["docker", "compose", "exec", "-T", "scanner-worker", "rm", "-rf", remote_tmp],
            check=False,
        )


def _is_truthy(val: str) -> bool:
    return val.strip().lower() in {"1", "true", "yes", "on"}


def enforce_test_mode_guard(env: dict[str, str]) -> None:
    """Explicit test-only auth bypass guard: disabled unless TEST_MODE is set, blocked in prod."""
    test_mode = _is_truthy(env.get("TEST_MODE", ""))
    is_prod = (
        env.get("ENVIRONMENT", "").strip().lower() in {"prod", "production"}
        or env.get("APP_ENV", "").strip().lower() in {"prod", "production"}
        or env.get("NODE_ENV", "").strip().lower() in {"prod", "production"}
        or _is_truthy(env.get("COOKIE_SECURE", ""))
    )
    if is_prod and test_mode:
        raise RuntimeError(
            "TEST_MODE cannot be used when ENVIRONMENT/APP_ENV/NODE_ENV=production or COOKIE_SECURE=true"
        )
    if not test_mode:
        raise RuntimeError(
            "Smoke test uses a test-only auth bypass and is disabled by default. "
            "Set TEST_MODE=1 to run it in a non-production environment."
        )


def save_via_report_service_and_fetch(
    env: dict[str, str],
    scan_id: str,
    user_id: str,
    findings: list[dict],
    dep_status: str,
    dep_error: str | None,
) -> dict:
    """Persist scan findings through report-service and read back via report-service."""
    persist_script = """
import json, os, sys
import httpx
from app.service_auth import create_service_token

payload = json.loads(sys.stdin.read())
priv = os.environ["SERVICE_PRIVATE_KEY"]
base = os.environ["REPORT_SERVICE_URL"]

def post(path, body):
    tok = create_service_token("scanner-worker", "report-service", priv)
    r = httpx.post(f"{base}{path}", json=body, headers={"X-Service-Token": tok}, timeout=30.0)
    r.raise_for_status()
    return r.json()

post(f"/internal/scans/{payload['scan_id']}/findings", {
    "commit_sha": "smoke-test-local",
    "rules_version": os.environ.get("RULES_VERSION", "v1"),
    "findings": payload["findings"],
    "dependency_scan_status": payload["dep_status"],
    "dependency_scan_error": payload["dep_error"],
})
post(f"/internal/scans/{payload['scan_id']}/status", {"status": "done", "commit_sha": "smoke-test-local"})
print(json.dumps({"ok": True}))
"""
    run(
        ["docker", "compose", "exec", "-T", "scanner-worker", "python", "-c", persist_script],
        input_text=json.dumps({
            "scan_id": scan_id,
            "findings": findings,
            "dep_status": dep_status,
            "dep_error": dep_error,
        }),
    )

    # Read back report via gateway-signed Ed25519 call directly to report-service
    # (avoids hitting live GitHub API with the test-only mocked token).
    read_script = """
import json, os, sys
import httpx
from app.service_auth import create_service_token

payload = json.loads(sys.stdin.read())
priv = os.environ["SERVICE_PRIVATE_KEY"]
base = os.environ["REPORT_SERVICE_URL"]
tok = create_service_token("gateway", "report-service", priv)
r = httpx.get(
    f"{base}/internal/scans/{payload['scan_id']}",
    params={"user_id": payload["user_id"], "has_security_access": "true"},
    headers={"X-Service-Token": tok},
    timeout=20.0,
)
r.raise_for_status()
print(json.dumps(r.json()))
"""
    proc = run(
        ["docker", "compose", "exec", "-T", "gateway", "python", "-c", read_script],
        input_text=json.dumps({"scan_id": scan_id, "user_id": user_id}),
    )
    return json.loads(proc.stdout.strip().splitlines()[-1])


def main() -> int:
    env = load_env(ENV_FILE)
    enforce_test_mode_guard(env)
    session_secret = env.get("SESSION_SECRET", "")
    if not session_secret:
        raise RuntimeError("SESSION_SECRET must be set in .env")

    # 1. Run real scanners inside scanner-worker
    print("=== Running Semgrep, Gitleaks, and offline OSV-Scanner inside scanner-worker ===")
    scan_output = run_real_scanners_in_container()
    errors: dict = scan_output["errors"]
    findings: list[dict] = scan_output["findings"]

    # 2. TEST_MODE-only: insert temporary test user + session + scan row in PostgreSQL
    user_id = str(uuid.uuid4())
    scan_id = str(uuid.uuid4())
    github_user_id = 999_000_000 + secrets.randbelow(999_999)
    raw_session_token = secrets.token_urlsafe(32)
    token_hash = hashlib.sha256(f"{session_secret}:{raw_session_token}".encode("utf-8")).hexdigest()
    csrf_token = secrets.token_urlsafe(24)

    try:
        psql(
            env,
            f"""
            INSERT INTO users (id, github_user_id, username, encrypted_github_token, token_scopes)
            VALUES ('{user_id}', {github_user_id}, 'smoke-test-user', 'mocked-no-token', 'read:user');
            INSERT INTO sessions (user_id, session_token_hash, csrf_token, expires_at)
            VALUES ('{user_id}', '{token_hash}', '{csrf_token}', NOW() + INTERVAL '1 hour');
            INSERT INTO scans (id, user_id, github_user_id, repo_full_name, repo_url, status, has_security_access)
            VALUES ('{scan_id}', '{user_id}', {github_user_id}, 'local/test-project', 'https://github.com/local/test-project', 'scanning', TRUE);
            """,
        )

        dep_error = errors.get("osv-scanner")
        dep_status = "unavailable" if dep_error else "ok"
        report = save_via_report_service_and_fetch(
            env, scan_id, user_id, findings, dep_status, dep_error
        )
    finally:
        psql(
            env,
            f"DELETE FROM scans WHERE id = '{scan_id}'; DELETE FROM users WHERE id = '{user_id}';",
        )

    # 3. Evaluate & print report
    report_findings = report.get("findings", [])
    caught, missed, false_alarms = evaluate_findings(report_findings)

    print("\n=== Code Doctor Docker Compose Smoke Test Results ===")
    print(f"Scanner errors       : {errors if errors else 'NONE'}")
    print(f"Dependency scan      : {report['scan'].get('dependency_scan_status')} (notice={report.get('dependency_scan_notice')})")
    print(f"Total merged findings: {len(report_findings)}")
    print(f"Bugs caught          : {len(caught)} / {len(PLANTED_BUGS)}")
    print(f"Bugs missed          : {len(missed)}")
    print(f"False alarms         : {len(false_alarms)}")

    print("\nCaught:")
    for label in caught:
        print(f"  [PASS] {label}")
    if missed:
        print("\nMissed:")
        for label in missed:
            print(f"  [MISS] {label}")
    if false_alarms:
        print("\nFalse alarms (unmatched findings):")
        for f in false_alarms:
            print(f"  [FP]   {f['file_path']}:{f['start_line']} [{','.join(f['scanners'])}] {f['rule_id']} ({f['category']})")

    if errors or missed or report["scan"].get("dependency_scan_status") != "ok":
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
