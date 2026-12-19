"""Subprocess runners for Semgrep, Gitleaks, and OSV-Scanner.

Never executes, installs, or builds scanned repository code or pasted fixes.
"""

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from typing import Any
import zipfile

OSV_REQUIRED_ECOSYSTEMS = ("PyPI", "npm")
DEFAULT_OSV_DB_MAX_AGE_DAYS = 7


class ScannerExecutionError(RuntimeError):
    """Raised loudly when a scanner binary or rule file fails."""


def _safe_env() -> dict[str, str]:
    path = os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin")
    scripts_dir = str(Path(sys.executable).parent / "Scripts")
    user_scripts_dir = str(
        Path.home() / "AppData" / "Roaming" / "Python" / f"Python{sys.version_info.major}{sys.version_info.minor}" / "Scripts"
    )
    path = f"{scripts_dir}{os.pathsep}{user_scripts_dir}{os.pathsep}{path}"
    tmp_root = tempfile.gettempdir()
    semgrep_dir = os.path.join(tmp_root, "semgrep")
    xdg_config = os.path.join(tmp_root, ".config")
    xdg_cache = os.path.join(tmp_root, ".cache")
    if os.name != "nt":
        for d in (semgrep_dir, xdg_config, xdg_cache):
            os.makedirs(d, exist_ok=True)
    home = os.environ.get("HOME", tmp_root)
    if os.name != "nt" and not os.access(home, os.W_OK):
        home = tmp_root
    env = {
        "PATH": path,
        "SEMGREP_SEND_METRICS": "off",
        "SEMGREP_DISABLE_VERSION_CHECK": "1",
        "SEMGREP_SETTINGS_FILE": os.path.join(semgrep_dir, "settings.yml"),
        "SEMGREP_USER_LOG_FILE": os.path.join(semgrep_dir, "semgrep.log"),
        "XDG_CONFIG_HOME": xdg_config,
        "XDG_CACHE_HOME": xdg_cache,
        "HOME": home,
    }
    for win_var in ("SYSTEMROOT", "TEMP", "TMP", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "PYTHONIOENCODING"):
        if win_var in os.environ:
            env[win_var] = os.environ[win_var]
    return env


def _semgrep_base_cmd() -> list[str] | None:
    exe = shutil.which("semgrep")
    if exe:
        return [exe]
    scripts_cand = Path(sys.executable).parent / "Scripts" / "semgrep.exe"
    if scripts_cand.exists():
        return [str(scripts_cand)]
    user_scripts = Path.home() / "AppData" / "Roaming" / "Python" / f"Python{sys.version_info.major}{sys.version_info.minor}" / "Scripts" / "semgrep.exe"
    if user_scripts.exists():
        return [str(user_scripts)]
    return None


def _read_code_context(file_path: Path, start_line: int, end_line: int, context_lines: int = 12) -> str:
    """Read nearby lines around a finding so only local context is sent to the LLM."""
    try:
        lines = file_path.read_text(encoding="utf-8", errors="replace").splitlines()
    except Exception:
        return ""
    low = max(0, start_line - 1 - context_lines)
    high = min(len(lines), end_line + context_lines)
    numbered = [f"{idx + 1}: {lines[idx]}" for idx in range(low, high)]
    return "\n".join(numbered)


def validate_semgrep_rules(rules_dir: Path, timeout_seconds: int = 45) -> list[Path]:
    """Validate every YAML rule file in rules_dir offline with Semgrep; fail loudly on any error.

    Uses a local parse/compile run against empty probe files instead of `--validate`
    because Semgrep's `--validate` fetches `p/semgrep-rule-lints` from semgrep.dev,
    which is blocked inside the egress-restricted scanner-worker container.
    """
    base = _semgrep_base_cmd()
    if not base:
        raise ScannerExecutionError("Semgrep CLI is not installed in this environment")

    rule_files = sorted(list(rules_dir.glob("*.yaml")) + list(rules_dir.glob("*.yml")))
    if not rule_files:
        raise ScannerExecutionError(f"No Semgrep rule files found in {rules_dir}")

    with tempfile.TemporaryDirectory(prefix="semgrep_validate_") as tmp:
        probe_dir = Path(tmp)
        probe_files = []
        for name in ("probe.py", "probe.js", "probe.ts"):
            p = probe_dir / name
            p.write_text("", encoding="utf-8")
            probe_files.append(str(p))

        for rule_file in rule_files:
            cmd = [
                *base,
                "--config",
                str(rule_file),
                "--json",
                "--quiet",
                "--no-git-ignore",
                "--disable-version-check",
                "--metrics=off",
                *probe_files,
            ]
            proc = subprocess.run(
                cmd,
                shell=False,
                capture_output=True,
                text=True,
                timeout=timeout_seconds,
                env=_safe_env(),
            )
            errors: list[str] = []
            if proc.stdout.strip():
                try:
                    parsed = json.loads(proc.stdout)
                    for err in parsed.get("errors", []):
                        errors.append(str(err.get("message") or err.get("long_msg") or err))
                except json.JSONDecodeError as exc:
                    errors.append(f"Invalid JSON from Semgrep: {exc}")
            elif proc.returncode not in (0, 1):
                errors.append(proc.stderr.strip() or f"exit code {proc.returncode}")
            else:
                errors.append(proc.stderr.strip() or "Semgrep produced no JSON output")

            if proc.returncode not in (0, 1) or errors:
                detail = "; ".join(errors) if errors else (proc.stderr.strip() or proc.stdout.strip())
                raise ScannerExecutionError(f"Semgrep rule validation failed for {rule_file.name}: {detail}")

    return rule_files


SUPPORTED_SEMGREP_EXTENSIONS = {".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}


def run_semgrep(target_dir: Path, rules_dir: Path, timeout_seconds: int = 90) -> list[dict[str, Any]]:
    """Run Semgrep using local YAML rules only (no network access); fail loudly on errors."""
    base = _semgrep_base_cmd()
    if not base:
        raise ScannerExecutionError("Semgrep CLI is not installed")

    target_files = [
        str(p)
        for p in sorted(target_dir.rglob("*"))
        if p.is_file()
        and ".git" not in p.parts
        and p.suffix.lower() in SUPPORTED_SEMGREP_EXTENSIONS
    ]
    if not target_files:
        return []

    cmd = [
        *base,
        "--config",
        str(rules_dir),
        "--json",
        "--quiet",
        "--no-git-ignore",
        "--disable-version-check",
        "--metrics=off",
        "--timeout",
        str(min(30, timeout_seconds)),
        *target_files,
    ]
    proc = subprocess.run(
        cmd,
        shell=False,
        capture_output=True,
        text=True,
        timeout=timeout_seconds,
        env=_safe_env(),
    )
    if proc.returncode not in (0, 1):
        raise ScannerExecutionError(
            f"Semgrep exited with code {proc.returncode}: {proc.stderr.strip() or proc.stdout.strip()}"
        )
    if not proc.stdout or not proc.stdout.strip():
        detail = proc.stderr.strip() or f"exit code {proc.returncode} with empty stdout"
        raise ScannerExecutionError(f"Semgrep produced no JSON output: {detail}")
    try:
        data = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise ScannerExecutionError(f"Semgrep returned invalid JSON: {exc}") from exc
    if not isinstance(data, dict) or "results" not in data:
        raise ScannerExecutionError("Semgrep returned unexpected JSON structure (missing 'results')")

    semgrep_errors = data.get("errors") or []
    if semgrep_errors:
        formatted = [
            str(err.get("message") or err.get("long_msg") or err.get("type") or err)
            for err in semgrep_errors
        ]
        raise ScannerExecutionError(f"Semgrep reported error(s): {'; '.join(formatted)}")

    findings: list[dict[str, Any]] = []
    for item in data.get("results", []):
        abs_path = Path(item.get("path", ""))
        try:
            rel_path = str(abs_path.relative_to(target_dir)).replace("\\", "/")
        except ValueError:
            rel_path = str(abs_path).replace("\\", "/")
        start = int(item.get("start", {}).get("line", 1))
        end = int(item.get("end", {}).get("line", start))
        extra = item.get("extra", {})
        meta = extra.get("metadata", {})
        snippet = _read_code_context(abs_path, start, end) or extra.get("lines", "")
        findings.append({
            "scanner": "semgrep",
            "rule_id": item.get("check_id", "semgrep-rule"),
            "file_path": rel_path,
            "start_line": start,
            "end_line": end,
            "snippet": snippet,
            "message": extra.get("message", "Potential issue detected by Semgrep"),
            "raw_severity": meta.get("mapped_severity") or extra.get("severity", "WARNING"),
            "category": meta.get("category", "security" if meta.get("security", True) else "logic_bug"),
            "is_security": bool(meta.get("security", True)),
            "cwe": meta.get("cwe"),
        })
    return findings


def run_gitleaks(target_dir: Path, config_path: Path, timeout_seconds: int = 60) -> list[dict[str, Any]]:
    """Run Gitleaks in --no-git mode over the shallow checkout; fail loudly on errors."""
    gitleaks_bin = shutil.which("gitleaks")
    if not gitleaks_bin:
        raise ScannerExecutionError("Gitleaks CLI is not installed in this environment")
    with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tf:
        report_file = Path(tf.name)
    try:
        cmd = [
            gitleaks_bin,
            "detect",
            "--source",
            str(target_dir),
            "--no-git",
            "--report-format",
            "json",
            "--report-path",
            str(report_file),
            "--exit-code",
            "0",
        ]
        if config_path.exists():
            cmd.extend(["--config", str(config_path)])

        try:
            proc = subprocess.run(
                cmd,
                shell=False,
                capture_output=True,
                text=True,
                timeout=timeout_seconds,
                env=_safe_env(),
            )
        except subprocess.TimeoutExpired as exc:
            raise ScannerExecutionError(f"Gitleaks timed out after {timeout_seconds}s") from exc
        except OSError as exc:
            raise ScannerExecutionError(f"Failed to execute Gitleaks: {exc}") from exc

        if proc.returncode != 0:
            detail = (proc.stderr or proc.stdout).strip()
            raise ScannerExecutionError(f"Gitleaks exited with code {proc.returncode}: {detail}")

        if not report_file.exists():
            raise ScannerExecutionError("Gitleaks did not produce a JSON report file")
        raw_json = report_file.read_text(encoding="utf-8", errors="replace").strip()
        if not raw_json:
            raise ScannerExecutionError("Gitleaks produced an empty report file")
        try:
            items = json.loads(raw_json)
        except json.JSONDecodeError as exc:
            raise ScannerExecutionError(f"Gitleaks returned invalid JSON: {exc}") from exc
        if not isinstance(items, list):
            raise ScannerExecutionError("Gitleaks JSON report must be a list")
    finally:
        report_file.unlink(missing_ok=True)

    findings: list[dict[str, Any]] = []
    for item in items:
        raw_file = str(item.get("File", ""))
        abs_path = Path(raw_file) if os.path.isabs(raw_file) else (target_dir / raw_file)
        try:
            rel_path = str(abs_path.relative_to(target_dir)).replace("\\", "/")
        except ValueError:
            rel_path = raw_file.replace("\\", "/")
        start = int(item.get("StartLine", 1))
        end = int(item.get("EndLine", start))
        secret_val = str(item.get("Secret") or item.get("Match") or "")
        snippet = _read_code_context(abs_path, start, end) or str(item.get("Match", ""))
        findings.append({
            "scanner": "gitleaks",
            "rule_id": item.get("RuleID", "gitleaks-secret"),
            "file_path": rel_path,
            "start_line": start,
            "end_line": end,
            "snippet": snippet,
            "raw_secret": secret_val,
            "message": item.get("Description", "Hardcoded secret detected by Gitleaks"),
            "raw_severity": "critical",
            "category": "hardcoded_secret",
            "is_security": True,
            "cwe": "CWE-798",
        })
    return findings


def validate_osv_db(
    osv_db_dir: Path,
    max_age_days: int = DEFAULT_OSV_DB_MAX_AGE_DAYS,
    ecosystems: tuple[str, ...] = OSV_REQUIRED_ECOSYSTEMS,
) -> Path:
    """Validate that the local offline OSV database exists, is valid, and is not outdated."""
    if not osv_db_dir.exists() or not osv_db_dir.is_dir():
        raise ScannerExecutionError(f"OSV offline database directory is missing: {osv_db_dir}")

    now = datetime.now(timezone.utc)
    checked_zips: list[Path] = []
    for eco in ecosystems:
        candidates = [
            osv_db_dir / "osv-scanner" / eco / "all.zip",
            osv_db_dir / eco / "all.zip",
        ]
        zip_path = next((p for p in candidates if p.is_file()), None)
        if zip_path is None:
            raise ScannerExecutionError(
                f"OSV offline database for {eco} is missing under {osv_db_dir}"
            )
        if zip_path.stat().st_size == 0 or not zipfile.is_zipfile(zip_path):
            raise ScannerExecutionError(
                f"OSV offline database archive for {eco} is corrupt or empty: {zip_path}"
            )
        checked_zips.append(zip_path)

    updated_at: datetime | None = None
    meta_path = osv_db_dir / "metadata.json"
    if meta_path.is_file():
        try:
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
            raw_ts = meta.get("updated_at")
            if raw_ts:
                parsed = datetime.fromisoformat(str(raw_ts).replace("Z", "+00:00"))
                updated_at = parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
        except Exception as exc:
            raise ScannerExecutionError(f"OSV offline database metadata.json is invalid: {exc}") from exc

    if updated_at is None:
        oldest_mtime = min(p.stat().st_mtime for p in checked_zips)
        updated_at = datetime.fromtimestamp(oldest_mtime, tz=timezone.utc)

    age_days = (now - updated_at).total_seconds() / 86400.0
    if max_age_days <= 0:
        raise ScannerExecutionError(f"Invalid OSV database max age configuration: {max_age_days}")
    if age_days > max_age_days:
        raise ScannerExecutionError(
            f"OSV offline database is outdated ({age_days:.1f} days old; max allowed is {max_age_days} days)"
        )

    return osv_db_dir


def run_osv_scanner(
    target_dir: Path,
    timeout_seconds: int = 60,
    osv_db_dir: Path | None = None,
    max_age_days: int = DEFAULT_OSV_DB_MAX_AGE_DAYS,
) -> list[dict[str, Any]]:
    """Run OSV-Scanner v1.9.1 fully offline against the local database; fail loudly on any error."""
    osv_bin = shutil.which("osv-scanner")
    if not osv_bin:
        raise ScannerExecutionError("OSV-Scanner CLI is not installed in this environment")

    if osv_db_dir is None:
        env_db = os.environ.get("OSV_DB_DIR") or os.environ.get("OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY")
        if env_db:
            osv_db_dir = Path(env_db)
        else:
            raise ScannerExecutionError(
                "OSV offline database path is not configured (set osv_db_dir or OSV_DB_DIR)"
            )

    validated_db = validate_osv_db(osv_db_dir, max_age_days=max_age_days)

    env = _safe_env()
    env["OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY"] = str(validated_db)
    # Explicitly clear proxy variables so OSV-Scanner cannot attempt network calls
    for proxy_var in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
        env.pop(proxy_var, None)

    cmd = [
        osv_bin,
        "--experimental-offline",
        "--experimental-offline-vulnerabilities",
        "--format",
        "json",
        "-r",
        str(target_dir),
    ]
    try:
        proc = subprocess.run(
            cmd,
            shell=False,
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
            env=env,
        )
    except subprocess.TimeoutExpired as exc:
        raise ScannerExecutionError(f"OSV-Scanner timed out after {timeout_seconds}s") from exc
    except OSError as exc:
        raise ScannerExecutionError(f"Failed to execute OSV-Scanner: {exc}") from exc

    # OSV-Scanner v1 exit codes: 0 = no vulns, 1 = vulns found, 128 = no package sources found
    if proc.returncode == 128:
        combined = f"{proc.stderr}\n{proc.stdout}".lower()
        if "no package sources found" in combined or "no packages found" in combined:
            return []
        raise ScannerExecutionError(
            f"OSV-Scanner exited with code 128: {(proc.stderr or proc.stdout).strip()}"
        )

    if proc.returncode not in (0, 1):
        detail = (proc.stderr or proc.stdout).strip()
        raise ScannerExecutionError(f"OSV-Scanner exited with code {proc.returncode}: {detail}")

    if not proc.stdout or not proc.stdout.strip():
        raise ScannerExecutionError("OSV-Scanner returned empty output")
    try:
        data = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise ScannerExecutionError(f"OSV-Scanner returned invalid JSON: {exc}") from exc

    if not isinstance(data, dict) or ("results" not in data):
        raise ScannerExecutionError("OSV-Scanner returned unexpected JSON structure (missing 'results')")

    results = data.get("results") or []
    if not isinstance(results, list):
        raise ScannerExecutionError("OSV-Scanner returned invalid 'results' field (expected list)")

    findings: list[dict[str, Any]] = []
    for res in results:
        source_path = str(res.get("source", {}).get("path", "dependencies"))
        try:
            rel_path = str(Path(source_path).relative_to(target_dir)).replace("\\", "/")
        except ValueError:
            rel_path = source_path.replace("\\", "/")
        for pkg in res.get("packages", []):
            pkg_info = pkg.get("package", {})
            pkg_name = pkg_info.get("name", "package")
            pkg_ver = pkg_info.get("version", "")
            for vuln in pkg.get("vulnerabilities", []):
                vuln_id = vuln.get("id", "OSV-UNKNOWN")
                summary = vuln.get("summary") or vuln.get("details", "Known dependency vulnerability")[:200]
                sev = "high"
                for s in vuln.get("severity", []):
                    score_str = str(s.get("score", ""))
                    if "9." in score_str or "10." in score_str:
                        sev = "critical"
                findings.append({
                    "scanner": "osv-scanner",
                    "rule_id": vuln_id,
                    "file_path": rel_path,
                    "start_line": 1,
                    "end_line": 1,
                    "snippet": f"{pkg_name}=={pkg_ver}" if pkg_ver else pkg_name,
                    "message": f"{pkg_name} ({pkg_ver}): {summary}",
                    "raw_severity": sev,
                    "category": "vulnerable_dependency",
                    "is_security": True,
                    "cwe": "CWE-1104",
                })
    return findings


def rescan_pasted_fix(
    code_snippet: str,
    language: str,
    rules_dir: Path,
    gitleaks_config: Path,
) -> dict[str, Any]:
    """Statically scan a student's pasted fix in an isolated temp directory.

    NEVER executes, compiles, or installs the snippet.
    """
    ext_map = {
        "python": ".py",
        "javascript": ".js",
        "typescript": ".ts",
    }
    ext = ext_map.get(language.lower(), ".py")
    temp_dir = Path(tempfile.mkdtemp(prefix="codedoctor_recheck_"))
    try:
        target = temp_dir / f"pasted_fix{ext}"
        target.write_text(code_snippet, encoding="utf-8")
        semgrep_hits = run_semgrep(temp_dir, rules_dir, timeout_seconds=30)
        gitleaks_hits = run_gitleaks(temp_dir, gitleaks_config, timeout_seconds=20)
        combined = semgrep_hits + gitleaks_hits
        return {
            "scanner_available": bool(_semgrep_base_cmd() or shutil.which("gitleaks")),
            "still_detected": len(combined) > 0,
            "match_count": len(combined),
            "matches": [
                {
                    "scanner": h["scanner"],
                    "rule_id": h["rule_id"],
                    "message": h["message"],
                    "line": h["start_line"],
                }
                for h in combined
            ],
            "note": (
                "Static scanner check completed without executing code. "
                "Passing static checks does not guarantee the fix is completely free of bugs."
            ),
        }
    finally:
        shutil.rmtree(temp_dir, ignore_errors=True)
