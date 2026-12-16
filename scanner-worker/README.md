# Scanner Worker

Runs as non-root (`10001:10001`) with a read-only root filesystem, tmpfs workspace, CPU/memory/time limits, and local rules updated by `update_rules.py`.

## Scanners Integrated
- **Semgrep** (`rules/python-security.yaml`, `rules/js-ts-security.yaml`)
- **Gitleaks** (`gitleaks.toml`)
- **OSV-Scanner** (dependency lockfile / manifest CVE check)

## Security Guarantees
- Never executes, installs, or builds cloned code or pasted fixes.
- Shallow clones (`--depth 1 --single-branch --no-tags`) into `/tmp` and deletes the directory immediately after scanning.
- Disables git symlinks and HTTP redirects (`core.symlinks=false`, `http.followRedirects=false`).
- Redacts detected secrets before storing, returning, or forwarding snippets.

## Running Tests
```bash
pytest
```
