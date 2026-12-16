# Code Doctor — 10-Bug Test Project

This directory contains **10 planted bugs and fake secrets** across Python, JavaScript/TypeScript, and dependency manifests to test Code Doctor's Semgrep, Gitleaks, and OSV-Scanner pipeline.

## Planted Issues
1. `python_app/app.py` — SQL Injection via f-string in `cursor.execute()` (`python.sql-injection-format`)
2. `python_app/app.py` — Command Injection via `subprocess.run(..., shell=True)` (`python.command-injection-subprocess`)
3. `python_app/app.py` — Code Injection via `eval()` (`python.code-eval-exec`)
4. `python_app/app.py` — Weak Password Hash via `hashlib.md5()` (`python.weak-hash-md5-sha1`)
5. `python_app/app.py` — Path Traversal via `open(os.path.join(...))` (`python.path-traversal-open`)
6. `python_app/auth_config.py` — Hardcoded fake secrets (`AKIAIOSFODNN7EXAMPLE`, `ghp_Fake...`, `SECRET_KEY`, `DB_PASSWORD`)
7. `js_app/client.ts` — DOM XSS via `container.innerHTML = userComment` (`js.xss-innerhtml`)
8. `js_app/server.js` — SQL Injection via template literal in `db.query()` (`js.sql-injection-template`)
9. `js_app/server.js` — Command Injection via `child_process.exec()` (`js.command-injection-exec`)
10. `requirements.txt` & `package.json` — Known vulnerable package versions (`Flask==0.12.0`, `PyYAML==5.3.1`, `lodash@4.17.15`) for OSV-Scanner.
