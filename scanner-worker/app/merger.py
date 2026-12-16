"""Merges, deduplicates, prioritizes, and redacts findings across Semgrep, Gitleaks, and OSV-Scanner."""

import hashlib
from typing import Any

from app.redaction import redact_secrets


SEVERITY_RANK = {
    "critical": 4,
    "high": 3,
    "medium": 2,
    "low": 1,
}


def normalize_severity(raw: str | None) -> str:
    if not raw:
        return "medium"
    val = str(raw).strip().lower()
    if val in ("critical", "crit"):
        return "critical"
    if val in ("high", "error"):
        return "high"
    if val in ("medium", "warning", "warn", "moderate"):
        return "medium"
    if val in ("low", "info", "note"):
        return "low"
    return "medium"


def _human_title(category: str, rule_id: str) -> str:
    titles = {
        "sql_injection": "SQL Injection Risk",
        "xss": "Cross-Site Scripting (XSS)",
        "hardcoded_secret": "Hardcoded Secret or Credential",
        "command_injection": "Command Injection Risk",
        "code_injection": "Unsafe Code Execution (eval/exec)",
        "path_traversal": "Path Traversal Risk",
        "insecure_deserialization": "Insecure Deserialization",
        "weak_crypto": "Weak Cryptography or Randomness",
        "ssrf": "Server-Side Request Forgery (SSRF) Risk",
        "vulnerable_dependency": "Vulnerable Dependency",
        "logic_bug": "Code Quality / Logic Bug",
    }
    return titles.get(category, f"Issue ({rule_id})")


def _dedup_key(file_path: str, start_line: int, category: str, rule_id: str) -> str:
    # Bucket lines in pairs of 3 so Semgrep & Gitleaks hitting adjacent lines merge cleanly
    line_bucket = start_line // 3
    if category == "vulnerable_dependency":
        raw = f"{file_path}|{category}|{rule_id}"
    else:
        raw = f"{file_path}|{line_bucket}|{category}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:24]


def merge_and_redact_findings(raw_findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Merge findings from multiple scanners, remove duplicates, and redact all secrets."""
    merged: dict[str, dict[str, Any]] = {}

    for item in raw_findings:
        file_path = str(item.get("file_path", "unknown")).replace("\\", "/")
        start_line = int(item.get("start_line", 1))
        end_line = int(item.get("end_line", start_line))
        category = str(item.get("category", "security"))
        rule_id = str(item.get("rule_id", "unknown-rule"))
        scanner = str(item.get("scanner", "unknown"))
        severity = normalize_severity(item.get("raw_severity"))
        is_security = bool(item.get("is_security", True))

        extra_secrets = [item["raw_secret"]] if item.get("raw_secret") else None
        redacted_snippet, previews = redact_secrets(str(item.get("snippet", "")), extra_secrets=extra_secrets)
        redacted_message, msg_previews = redact_secrets(str(item.get("message", "")), extra_secrets=extra_secrets)
        all_previews = list(dict.fromkeys(previews + msg_previews))

        key = _dedup_key(file_path, start_line, category, rule_id)
        if key not in merged:
            fingerprint = hashlib.sha256(
                f"{file_path}:{start_line}:{category}:{rule_id}".encode("utf-8")
            ).hexdigest()[:32]
            merged[key] = {
                "fingerprint": fingerprint,
                "scanners": [scanner],
                "category": category,
                "is_security": is_security,
                "rule_id": rule_id,
                "severity": severity,
                "file_path": file_path,
                "start_line": start_line,
                "end_line": end_line,
                "snippet": redacted_snippet,
                "redacted_secret_preview": ", ".join(all_previews) if all_previews else None,
                "cwe": item.get("cwe"),
                "title": _human_title(category, rule_id),
                "scanner_message": redacted_message,
            }
        else:
            existing = merged[key]
            if scanner not in existing["scanners"]:
                existing["scanners"].append(scanner)
            if SEVERITY_RANK[severity] > SEVERITY_RANK[existing["severity"]]:
                existing["severity"] = severity
            existing["start_line"] = min(existing["start_line"], start_line)
            existing["end_line"] = max(existing["end_line"], end_line)
            existing["is_security"] = existing["is_security"] or is_security
            if not existing["redacted_secret_preview"] and all_previews:
                existing["redacted_secret_preview"] = ", ".join(all_previews)
            if len(redacted_snippet) > len(existing["snippet"]):
                existing["snippet"] = redacted_snippet

    results = list(merged.values())
    results.sort(key=lambda f: (-SEVERITY_RANK[f["severity"]], f["file_path"], f["start_line"]))
    return results
