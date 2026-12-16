# Egress Proxy

Squid HTTPS CONNECT proxy with a strict domain allowlist (`github.com` and `.github.com` on port `443` only).
`scanner-worker` is attached only to internal Docker networks (`internal_net` and `scanner_proxy_net`, both `internal: true`), so all outbound traffic must traverse this proxy and non-GitHub destinations are denied.

## Verification
```bash
# Allowed: github.com returns HTTP 200/301 via proxy
docker compose exec scanner-worker curl -sI https://github.com | head -n 5

# Blocked by proxy allowlist (403 Forbidden from Squid):
docker compose exec scanner-worker curl -vI https://example.com

# Blocked by internal Docker network isolation (no direct internet route):
docker compose exec scanner-worker curl --noproxy '*' -m 5 https://1.1.1.1
```
