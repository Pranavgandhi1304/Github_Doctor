"""Periodic rules and advisory cache updater for scanner-worker.

Runs in the separate `rules-updater` container so `scanner-worker` itself
stays offline from arbitrary rule registries and runs with a read-only rules mount.
"""

import argparse
import os
import shutil
import time
from pathlib import Path


def sync_local_rules(src_dir: Path, dst_dir: Path) -> None:
    dst_dir.mkdir(parents=True, exist_ok=True)
    for yaml_file in src_dir.glob("*.yaml"):
        shutil.copy2(yaml_file, dst_dir / yaml_file.name)


def main() -> None:
    parser = argparse.ArgumentParser(description="Update local scanner rules cache")
    parser.add_argument("--loop", action="store_true", help="Run continuously on interval")
    args = parser.parse_args()

    src_rules = Path(__file__).parent / "rules"
    dst_rules = Path(os.environ.get("RULES_DIR", "/app/rules_cache"))
    interval = int(os.environ.get("UPDATE_INTERVAL_SECONDS", "86400"))

    while True:
        sync_local_rules(src_rules, dst_rules)
        print(f"[rules-updater] Synced {len(list(dst_rules.glob('*.yaml')))} rule files to {dst_rules}")
        if not args.loop:
            break
        time.sleep(interval)


if __name__ == "__main__":
    main()
