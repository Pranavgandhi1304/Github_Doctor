# Auth Service

Handles GitHub OAuth sign-in (with minimum scopes), encrypted token storage, user sessions, CSRF tokens, and repository `admin`/`push` access verification.

## Endpoints (Internal Only)
All endpoints require a short-lived signed service token (`X-Service-Token`, `HS256`, `aud="auth-service"`):
- `POST /internal/oauth/login` — Generates GitHub OAuth URL and CSRF `state`.
- `POST /internal/oauth/callback` — Verifies `state`, exchanges OAuth `code`, encrypts token with Fernet, creates session, logs audit event.
- `POST /internal/sessions/verify` — Validates a session token and returns user identity + CSRF token.
- `POST /internal/sessions/logout` — Revokes a session.
- `GET /internal/repos/by-username/{username}` — Lists repositories for a GitHub username.
- `GET /internal/repos/owned` — Lists repositories owned by the authenticated user (for Profile Health).
- `POST /internal/repos/check-access` — Checks repo existence, size, default branch, latest commit SHA, and whether user has `admin` or `push` permission.
- `POST /internal/repos/clone-token` — Issues the decrypted GitHub token exclusively to `scanner-worker` (`iss="scanner-worker"`).

## Running Tests
```bash
pytest
```
