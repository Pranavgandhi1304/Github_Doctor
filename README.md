# Code Doctor

**Code Doctor** is a full-stack web application that scans GitHub repositories for bugs, security vulnerabilities, and leaked secrets, and helps students understand and fix them through guided hints, proof-of-bug demonstrations, and safe re-checks.

---

## Architecture & Modules

```mermaid
flowchart LR
    User([User / Browser]) --> FE["frontend (:3000)\nNext.js + Tailwind"]
    FE --> GW["gateway (:8000)\nAPI, CSRF, Quotas"]

    subgraph internal_net ["internal_net (internal: true)"]
        GW --> AUTH["auth-service\nGitHub OAuth, Sessions"]
        GW --> REPORT["report-service\nReports & Cache"]
        GW --> SCAN["scanner-worker\nSemgrep, Gitleaks, OSV (offline)"]
        GW --> AI["ai-service\nLLM Verification & Hints"]
        AUTH --> PG[(PostgreSQL)]
        REPORT --> PG
        AUTH --> REDIS[(Redis)]
        GW --> REDIS
        REPORT --> REDIS
        SCAN --> REDIS
        AI --> REDIS
        SCAN --> REPORT
        SCAN --> AUTH
        SCAN --> AI
        AI --> REPORT
    end

    subgraph scanner_proxy_net ["scanner_proxy_net (internal: true)"]
        SCAN -->|"HTTPS_PROXY :3128"| SQUID["egress-proxy\nSquid allowlist"]
    end

    SQUID -->|"github.com:443 only"| GH[("github.com")]
    AI -->|"egress_net"| LLM[("LLM Provider API")]
    UPD["rules-updater\nPyPI & npm OSV DBs"] -->|"updater_egress_net"| OSV[("osv-vulnerabilities\nstorage.googleapis.com")]
    UPD -->|write| CACHE[("rules_cache volume")]
    CACHE -.->|read-only| SCAN
```

| Module | Path | Responsibility | Exposed? |
| --- | --- | --- | --- |
| `frontend` | [`frontend/`](frontend/README.md) | Next.js + TypeScript + Tailwind CSS UI with Sakura dark/light theme | Public (`:3000`) |
| `gateway` | [`gateway/`](gateway/README.md) | Single public API entry point, validation, CSRF, rolling 5h quotas, IP rate limit | Public (`:8000`) |
| `auth-service` | [`auth-service/`](auth-service/README.md) | GitHub OAuth (minimum permissions), encrypted tokens, sessions, repo access checks | Internal only |
| `scanner-worker` | [`scanner-worker/`](scanner-worker/README.md) | Non-root shallow clone + Semgrep, Gitleaks, offline OSV-Scanner + dedup + redaction | Internal + `egress-proxy` only |
| `rules-updater` | [`scanner-worker/update_rules.py`](scanner-worker/update_rules.py) | Syncs local YAML rules and downloads PyPI/npm OSV offline databases into `rules_cache` | `updater_egress_net` only |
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
4. Code Doctor strictly enforces `read:user` only (`GITHUB_OAUTH_SCOPES=read:user`) — it never requests `repo` write access. Set `COOKIE_SECURE=true` in production (HTTPS).
5. OAuth uses a server-stored random `state` bound to a short-lived `HttpOnly` `cd_oauth_state` cookie plus PKCE (`S256`). Tokens are encrypted with Fernet at rest and never sent to the browser or written to logs.

### Testing With Two Real GitHub Accounts
1. Create a **public** test repository under **Account A** (e.g. `account-a/code-doctor-demo`) containing a planted code bug and a fake secret (or push `test-project/`).
2. Sign in as **Account A** at `http://localhost:3000`:
   - Confirm the navbar displays Account A's GitHub avatar, `@username`, scan quota, and Logout button.
   - Scan `https://github.com/account-a/code-doctor-demo`. Because Account A has `admin`/`push` permissions, both code-quality **and** security findings are visible.
   - Open **Profile Health** — verify only Account A's public owned repositories appear and you can run a batch within the remaining scan quota.
3. Log out, then sign in as **Account B** (no collaborator access on Account A's repo):
   - Try opening Account A's scan URL directly (`/scans/<id>`) -> must return `403` / error.
   - Scan `https://github.com/account-a/code-doctor-demo` as Account B -> only non-security code-quality findings appear; security findings are hidden with a notice.
   - Grant Account B **push** collaborator access on GitHub and refresh the report -> security findings appear immediately (permissions are re-checked on every report view).
   - Revoke Account B's collaborator access and refresh -> security findings are hidden again.
   - Try scanning a private repository -> rejected with `"Private repositories are not supported yet. Please select a public repository."`.
   - Click **Cancel** on GitHub's authorize screen -> `/auth/callback` displays a friendly cancelled-authorization message.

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

Verify from a running stack using the automated check script:
```bash
docker compose exec -T scanner-worker sh < scripts/check_egress.sh
```
It asserts that `github.com` succeeds via Squid while `example.com`, `api.osv.dev`, and raw IP `1.1.1.1` (both via proxy and with `--noproxy '*'`) are blocked.

---

## Detection Accuracy (`test-project` — 10 Planted Bugs)

Measured with `scripts/smoke_test_compose.py`'s evaluator against [`test-project/`](test-project/README.md):

| Run Scope | Bugs Caught | Missed | False Alarms | Notes |
| --- | --- | --- | --- | --- |
| Host run (Semgrep only) | **9 / 10** | 1 (Bug 10: vulnerable deps) | **0** | `gitleaks` and `osv-scanner` binaries are not installed on the Windows host; all 9 Python/JS/TS code & secret bugs were caught (10 merged findings, zero false alarms). |
| Full container / CI (`Semgrep + Gitleaks + offline OSV`) | **10 / 10** | **0** | **0** | Measured via `python scripts/smoke_test_compose.py` inside Docker Compose: 20 merged findings, zero scanner errors, `Dependency scan: ok`, including `Flask==0.12.0`, `PyYAML==5.3.1`, and `lodash@4.17.15`. |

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
