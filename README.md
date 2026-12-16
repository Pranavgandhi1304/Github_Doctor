# Code Doctor

**Code Doctor** is a full-stack web application that scans GitHub repositories for bugs, security vulnerabilities, and leaked secrets, and helps students understand and fix them through guided hints, proof-of-bug demonstrations, and safe re-checks.

---

## Architecture & Modules

| Module | Path | Responsibility | Exposed? |
| --- | --- | --- | --- |
| `frontend` | [`frontend/`](frontend/README.md) | Next.js + TypeScript + Tailwind CSS UI with Sakura dark/light theme | Public (`:3000`) |
| `gateway` | [`gateway/`](gateway/README.md) | Single public API entry point, validation, CSRF, rolling 5h quotas, IP rate limit | Public (`:8000`) |
| `auth-service` | [`auth-service/`](auth-service/README.md) | GitHub OAuth (minimum permissions), encrypted tokens, sessions, repo access checks | Internal only |
| `scanner-worker` | [`scanner-worker/`](scanner-worker/README.md) | Non-root shallow clone + Semgrep, Gitleaks, OSV-Scanner + dedup + redaction | Internal + `egress-proxy` only |
| `egress-proxy` | [`egress-proxy/`](egress-proxy/README.md) | Squid HTTPS allowlist proxy restricting `scanner-worker` egress to `github.com` only | Internal proxy (`:3128`) |
| `ai-service` | [`ai-service/`](ai-service/README.md) | Priority-queued LLM verification, explanations, hints, and graceful fallback | Internal + LLM egress |
| `report-service` | [`report-service/`](report-service/README.md) | PostgreSQL persistence, commit cache, access-filtered reports, history, Profile Health | Internal only |

---

## Setup Instructions

### 1. Create a GitHub OAuth App (Minimum Permissions)
1. Go to **GitHub -> Settings -> Developer settings -> OAuth Apps -> New OAuth App**.
2. Set:
   - **Application name**: `Code Doctor (Local)`
   - **Homepage URL**: `http://localhost:3000`
   - **Authorization callback URL**: `http://localhost:3000/auth/callback`
3. Copy the **Client ID** and generate a **Client Secret**.
4. Code Doctor requests `read:user` by default (`GITHUB_OAUTH_SCOPES=read:user`) for minimum permissions.

### 2. Configure `.env` (No Default Secrets)
`docker-compose.yml` has **no fallback default secrets** and every backend service validates secret length, Fernet key format, and Ed25519 keypairs at startup.

```bash
cp .env.example .env
python scripts/generate_keys.py
```
Paste the generated values (`POSTGRES_PASSWORD`, `SESSION_SECRET`, `CSRF_SECRET`, `TOKEN_ENCRYPTION_KEY`, and all 5 service Ed25519 keypairs) plus `GITHUB_CLIENT_ID`, `GITHUB_CLIENT_SECRET`, and your `LLM_*` settings into `.env` (updating `DATABASE_URL` with your `POSTGRES_PASSWORD`).

### 3. Run with Docker Compose
```bash
docker compose up --build
```
- Web app: `http://localhost:3000`
- API Gateway: `http://localhost:8000`

---

## Verifying `scanner-worker` `github.com`-Only Egress
`scanner-worker` is attached only to `internal_net` and `scanner_proxy_net` (both `internal: true`), with `HTTPS_PROXY=http://egress-proxy:3128`. `egress-proxy` runs Squid with a strict allowlist (`github.com` and `.github.com` on port `443`).

Verify from a running stack:
```bash
# 1. Allowed: github.com succeeds through the proxy
docker compose exec scanner-worker curl -sI https://github.com | head -n 5

# 2. Denied by Squid allowlist (returns HTTP 403 Forbidden)
docker compose exec scanner-worker curl -vI https://example.com

# 3. Denied by Docker internal network isolation (no direct route without proxy)
docker compose exec scanner-worker curl --noproxy '*' -m 5 https://1.1.1.1
```

---

## Security Controls Summary
- **Never executes or builds scanned code**: `scanner-worker` shallow-clones (`--depth 1`, `core.symlinks=false`, `http.followRedirects=false`) into a temporary folder and deletes it immediately after scanning.
- **Asymmetric zero-trust service auth + replay protection**: Each service signs short-lived `EdDSA` (`Ed25519`) tokens with its own private key. Receivers verify the token against the claimed `iss` public key and consume the `jti` once in Redis (`SET ... NX EX`).
- **Fail-loud rule loading**: `run_semgrep` raises `ScannerExecutionError` if Semgrep emits any `"errors"` or invalid rule syntax.
- **Access control & redaction**: Users see only their own reports; security findings require GitHub `admin` or `push` access; secrets are redacted before storage, UI display, and LLM calls.
- **Rolling quotas**: Atomic Redis Lua scripts enforce 5 repository scans per 5 hours (refunding failed scans and cache hits) and 20 pasted-fix re-checks per 5 hours.

---

## Running Module Tests
```bash
cd auth-service && pytest
cd scanner-worker && pytest
cd ai-service && pytest
cd report-service && pytest
cd gateway && pytest
cd frontend && npm test && npx tsc --noEmit && npm run build
```
