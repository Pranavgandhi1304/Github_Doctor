"""Backend access control enforcement for reports and security findings."""

from fastapi import HTTPException, status

from app.models import Finding, Scan


def assert_scan_owner(scan: Scan | None, requesting_user_id: str) -> Scan:
    if scan is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan report not found")
    if scan.user_id != requesting_user_id:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="You may only view your own scan reports")
    return scan


def filter_findings_for_user(scan: Scan, findings: list[Finding]) -> tuple[list[Finding], int]:
    """Strip security findings unless the backend verified admin or push access."""
    if scan.has_security_access:
        return findings, 0
    visible = [f for f in findings if not f.is_security]
    redacted_count = len(findings) - len(visible)
    return visible, redacted_count


def compute_summary_counts(findings: list[Finding]) -> dict[str, int]:
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for f in findings:
        if f.not_a_bug:
            continue
        sev = (f.ai_severity or f.severity or "medium").lower()
        if sev in counts:
            counts[sev] += 1
    return counts
