# Report Service

Manages scan records, commit-based caching, findings storage, user-only and permission-filtered report retrieval, Learning Mode re-checks, Proof-of-Bug examples, Leaked Key remediation guides, scan history, and Profile Health reports.

## Access Control Rules
- Users can only view their own scans (`scan.user_id == user_id`).
- Security findings (`is_security=True`) are stripped on the backend unless `scan.has_security_access` (`admin` or `push` permission on the repo) is `True`.
- Failed scans automatically release the user's reserved quota slot in Redis.

## Running Tests
```bash
pytest
```
