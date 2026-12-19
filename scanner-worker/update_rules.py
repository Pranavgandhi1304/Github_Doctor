"""Periodic rules and offline OSV vulnerability database updater.

Runs in the separate `rules-updater` container (the only service tasked with
fetching OSV offline databases for PyPI and npm) so `scanner-worker` itself
stays restricted to github.com egress and mounts `/app/rules_cache` read-only.
"""

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time
import urllib.request
import zipfile

OSV_ECOSYSTEMS = ("PyPI", "npm")
OSV_DB_BASE_URL = "https://osv-vulnerabilities.storage.googleapis.com"


def sync_local_rules(src_dir: Path, dst_dir: Path) -> int:
    dst_dir.mkdir(parents=True, exist_ok=True)
    count = 0
    for yaml_file in src_dir.glob("*.yaml"):
        tmp_dst = dst_dir / f".{yaml_file.name}.tmp"
        shutil.copy2(yaml_file, tmp_dst)
        os.replace(tmp_dst, dst_dir / yaml_file.name)
        count += 1
    return count


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _validate_osv_zip(zip_path: Path, ecosystem: str) -> int:
    if not zip_path.exists() or zip_path.stat().st_size == 0:
        raise RuntimeError(f"Downloaded OSV database for {ecosystem} is missing or empty: {zip_path}")
    if not zipfile.is_zipfile(zip_path):
        raise RuntimeError(f"Downloaded OSV database for {ecosystem} is not a valid zip archive: {zip_path}")
    with zipfile.ZipFile(zip_path, "r") as zf:
        json_entries = [name for name in zf.namelist() if name.endswith(".json")]
        if not json_entries:
            raise RuntimeError(f"Downloaded OSV database for {ecosystem} contains no JSON advisory entries")
        return len(json_entries)


def _download_with_osv_cli(staging_dir: Path, ecosystems: tuple[str, ...]) -> dict[str, Path]:
    """Use OSV-Scanner v1.9.1 offline download flags when the CLI is available."""
    osv_bin = shutil.which("osv-scanner")
    if not osv_bin:
        raise FileNotFoundError("osv-scanner binary not found")

    seed_dir = staging_dir / "_seed"
    seed_dir.mkdir(parents=True, exist_ok=True)
    if "PyPI" in ecosystems:
        (seed_dir / "requirements.txt").write_text("requests==2.31.0\n", encoding="utf-8")
    if "npm" in ecosystems:
        (seed_dir / "package-lock.json").write_text(
            json.dumps(
                {
                    "name": "osv-db-seed",
                    "lockfileVersion": 3,
                    "requires": True,
                    "packages": {
                        "": {"dependencies": {"lodash": "4.17.21"}},
                        "node_modules/lodash": {"version": "4.17.21"},
                    },
                },
                indent=2,
            ),
            encoding="utf-8",
        )

    cache_dir = staging_dir / "cache"
    cache_dir.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ)
    env["OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY"] = str(cache_dir)

    cmd = [
        osv_bin,
        "--experimental-offline",
        "--experimental-download-offline-databases",
        "--format",
        "json",
        "-r",
        str(seed_dir),
    ]
    proc = subprocess.run(cmd, shell=False, capture_output=True, text=True, timeout=600, env=env)
    if proc.returncode not in (0, 1):
        raise RuntimeError(
            f"osv-scanner offline database download failed (exit {proc.returncode}): "
            f"{(proc.stderr or proc.stdout).strip()}"
        )

    found: dict[str, Path] = {}
    for eco in ecosystems:
        candidates = [
            cache_dir / "osv-scanner" / eco / "all.zip",
            cache_dir / eco / "all.zip",
        ]
        match = next((p for p in candidates if p.exists()), None)
        if not match:
            raise RuntimeError(f"osv-scanner did not produce all.zip for ecosystem {eco}")
        found[eco] = match
    return found


def _download_from_osv_gcs(staging_dir: Path, ecosystems: tuple[str, ...]) -> dict[str, Path]:
    """Download official OSV ecosystem bulk archives directly over HTTPS."""
    found: dict[str, Path] = {}
    for eco in ecosystems:
        url = f"{OSV_DB_BASE_URL}/{eco}/all.zip"
        dest = staging_dir / "osv-scanner" / eco / "all.zip"
        dest.parent.mkdir(parents=True, exist_ok=True)
        req = urllib.request.Request(url, headers={"User-Agent": "code-doctor-rules-updater/1.0"})
        with urllib.request.urlopen(req, timeout=300) as resp:
            if resp.status != 200:
                raise RuntimeError(f"Unexpected HTTP {resp.status} downloading {url}")
            with dest.open("wb") as fh:
                shutil.copyfileobj(resp, fh)
        found[eco] = dest
    return found


def update_osv_databases(
    osv_db_dir: Path,
    ecosystems: tuple[str, ...] = OSV_ECOSYSTEMS,
) -> dict:
    """Atomically download and verify OSV offline databases for the given ecosystems."""
    osv_db_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="osv_update_") as tmp:
        staging_dir = Path(tmp)
        try:
            downloaded = _download_with_osv_cli(staging_dir, ecosystems)
            method = "osv-scanner-cli"
        except FileNotFoundError:
            downloaded = _download_from_osv_gcs(staging_dir, ecosystems)
            method = "osv-gcs-https"

        meta_ecosystems: dict[str, dict] = {}
        for eco, src_zip in downloaded.items():
            entry_count = _validate_osv_zip(src_zip, eco)
            target_zip = osv_db_dir / "osv-scanner" / eco / "all.zip"
            target_zip.parent.mkdir(parents=True, exist_ok=True)
            tmp_target = target_zip.parent / f".all.zip.tmp.{os.getpid()}"
            shutil.copy2(src_zip, tmp_target)
            os.replace(tmp_target, target_zip)
            meta_ecosystems[eco] = {
                "path": str(target_zip.relative_to(osv_db_dir)).replace("\\", "/"),
                "size_bytes": target_zip.stat().st_size,
                "sha256": _sha256_file(target_zip),
                "advisory_count": entry_count,
            }

        metadata = {
            "schema_version": 1,
            "updated_at": datetime.now(timezone.utc).isoformat(),
            "method": method,
            "source": OSV_DB_BASE_URL,
            "ecosystems": meta_ecosystems,
        }
        meta_path = osv_db_dir / "metadata.json"
        tmp_meta = osv_db_dir / f".metadata.json.tmp.{os.getpid()}"
        tmp_meta.write_text(json.dumps(metadata, indent=2), encoding="utf-8")
        os.replace(tmp_meta, meta_path)
        return metadata


def main() -> None:
    parser = argparse.ArgumentParser(description="Update local scanner rules and OSV offline databases")
    parser.add_argument("--loop", action="store_true", help="Run continuously on interval")
    args = parser.parse_args()

    src_rules = Path(__file__).parent / "rules"
    dst_rules = Path(os.environ.get("RULES_DIR", "/app/rules_cache"))
    osv_db_dir = Path(os.environ.get("OSV_DB_DIR", str(dst_rules / "osv")))
    interval = int(os.environ.get("UPDATE_INTERVAL_SECONDS", "86400"))

    while True:
        rule_count = sync_local_rules(src_rules, dst_rules)
        print(f"[rules-updater] Synced {rule_count} rule files to {dst_rules}", flush=True)
        try:
            meta = update_osv_databases(osv_db_dir)
            counts = {k: v["advisory_count"] for k, v in meta["ecosystems"].items()}
            print(
                f"[rules-updater] Updated OSV offline DBs in {osv_db_dir} via {meta['method']}: {counts}",
                flush=True,
            )
        except Exception as exc:
            print(f"[rules-updater] ERROR updating OSV offline DBs: {exc}", flush=True)
            if not args.loop:
                raise
        if not args.loop:
            break
        time.sleep(interval)


if __name__ == "__main__":
    main()
