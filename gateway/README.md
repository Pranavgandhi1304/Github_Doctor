# API Gateway

Single public API entry point for Code Doctor.

## Responsibilities
- Strict `github.com` URL and input validation (blocks SSRF, non-HTTPS, credentials, path traversal).
- Session cookie authentication + CSRF validation on state-changing routes.
- Atomic rolling 5-hour scan quota (`5` per GitHub user ID) via Redis Lua script, releasing slots on cache hits and failed scans.
- Separate rolling 5-hour pasted-fix re-check quota (`20` per GitHub user ID) + per-IP rate limiting.
- Short-lived signed `X-Service-Token` (`HS256`) calls to internal services (`auth-service`, `scanner-worker`, `report-service`).

## Running Tests
```bash
pytest
```
