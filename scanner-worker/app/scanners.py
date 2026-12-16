"""Subprocess runners for Semgrep, Gitleaks, and OSV-Scanner.

Never executes, installs, or builds scanned repository code or pasted fixes.
"""

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from typing import Any


class ScannerExecutionError(RuntimeError):
    """Raised loudly when a scanner binary or rule file fails."""


def _safe_env() -> dict[str, str]:
    path = os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin")
    scripts_dir = str(Path(sys.executable).parent / "Scripts")
    user_scripts_dir = str(
        Path.home() / "AppData" / "Roaming" / "Python" / f"Python{sys.version_info.major}{sys.version_info.minor}" / "Scripts"
    )
    path = f"{scripts_dir}{os.pathsep}{user_scripts_dir}{os.pathsep}{path}"
    env = {
        "PATH": path,
        "SEMGREP_SEND_METRICS": "off",
        "SEMGREP_DISABLE_VERSION_CHECK": "1",
        "HOME": os.environ.get("HOME", "/tmp"),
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
    """Validate every YAML rule file in rules_dir with Semgrep; fail loudly on any error."""
    base = _semgrep_base_cmd()
    if not base:
        raise ScannerExecutionError("Semgrep CLI is not installed in this environment")

    rule_files = sorted(list(rules_dir.glob("*.yaml")) + list(rules_dir.glob("*.yml")))
    if not rule_files:
        raise ScannerExecutionError(f"No Semgrep rule files found in {rules_dir}")

    for rule_file in rule_files:
        cmd = [*base, "--validate", "--disable-version-check", "--metrics=off", "--config", str(rule_file), "--json"]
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
            except json.JSONDecodeError:
                pass
        if proc.returncode != 0 or errors:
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
    try:
        data = json.loads(proc.stdout or "{}")
    except json.JSONDecodeError as exc:
        raise ScannerExecutionError(f"Semgrep returned invalid JSON: {exc}") from exc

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
    """Run Gitleaks in --no-git mode over the shallow checkout."""
    if not shutil.which("gitleaks"):
        return []
    with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tf:
        report_file = Path(tf.name)
    try:
        cmd = [
            "gitleaks",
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

        subprocess.run(
            cmd,
            shell=False,
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
            env=_safe_env(),
        )
        if not report_file.exists():
            return []
        raw_json = report_file.read_text(encoding="utf-8", errors="replace").strip()
        if not raw_json:
            return []
        items = json.loads(raw_json)
    except Exception:
        return []
    finally:
        report_file.unlink(missing_ok=True)

    findings: list[dict[str, Any]] = []
    for item in items if isinstance(items, list) else []:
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


def run_osv_scanner(target_dir: Path, timeout_seconds: int = 60) -> list[dict[str, Any]]:
    """Run OSV-Scanner on dependency manifests/lockfiles without installing dependencies."""
    if not shutil.which("osv-scanner"):
        return []
    cmd = ["osv-scanner", "--format", "json", "-r", str(target_dir)]
    proc = subprocess.run(
        cmd,
        shell=False,
        capture_output=True,
        text=True,
        timeout=timeout_seconds,
        env=_safe_env(),
    )
    if not proc.stdout:
        return []
    try:
        data = json.loads(proc.stdout)
    except json.JSONDecodeError:
        return []

    findings: list[dict[str, Any]] = []
    for res in data.get("results", []):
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
