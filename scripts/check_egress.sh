#!/bin/sh
# Verify scanner-worker egress restrictions from inside the container.
#
# Usage (from repo root with Docker Compose stack running):
#   docker compose exec -T scanner-worker sh < scripts/check_egress.sh
# Or directly inside scanner-worker:
#   sh /path/to/check_egress.sh

set -u

FAILURES=0

check_allowed() {
  label="$1"
  url="$2"
  shift 2

  output="$(curl -sS -o /dev/null -w "%{http_code}" --max-time 10 "$@" "$url" 2>&1)"
  rc=$?
  if [ "$rc" -eq 0 ] && [ "$output" -ge 200 ] 2>/dev/null && [ "$output" -lt 400 ] 2>/dev/null; then
    printf "[PASS] %-38s expected=ALLOWED actual=HTTP %s (rc=%d)\n" "$label" "$output" "$rc"
  else
    printf "[FAIL] %-38s expected=ALLOWED actual=%s (rc=%d)\n" "$label" "$output" "$rc"
    FAILURES=$((FAILURES + 1))
  fi
}

check_blocked() {
  label="$1"
  url="$2"
  shift 2

  output="$(curl -sS -o /dev/null -w "%{http_code}" --max-time 8 "$@" "$url" 2>&1)"
  rc=$?
  if [ "$rc" -ne 0 ] || [ "$output" = "403" ] || [ "$output" = "000" ]; then
    printf "[PASS] %-38s expected=BLOCKED actual=blocked (http=%s, rc=%d)\n" "$label" "$output" "$rc"
  else
    printf "[FAIL] %-38s expected=BLOCKED actual=REACHABLE (http=%s, rc=%d)\n" "$label" "$output" "$rc"
    FAILURES=$((FAILURES + 1))
  fi
}

echo "=== Code Doctor scanner-worker Egress Check ==="
echo "HTTPS_PROXY=${HTTPS_PROXY:-<unset>}"
echo "HTTP_PROXY=${HTTP_PROXY:-<unset>}"
echo "NO_PROXY=${NO_PROXY:-<unset>}"
echo

check_allowed "github.com (via proxy)"     "https://github.com"
check_blocked "example.com (via proxy)"    "https://example.com"
check_blocked "api.osv.dev (via proxy)"    "https://api.osv.dev/v1/query"
check_blocked "1.1.1.1 raw IP (via proxy)" "https://1.1.1.1"
check_blocked "1.1.1.1 raw IP (--noproxy)" "https://1.1.1.1" --noproxy '*'

echo
if [ "$FAILURES" -eq 0 ]; then
  echo "RESULT: ALL EGRESS CHECKS PASSED"
  exit 0
else
  echo "RESULT: $FAILURES EGRESS CHECK(S) FAILED"
  exit 1
fi
