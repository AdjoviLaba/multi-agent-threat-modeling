"""Run folders: results/<YYYY-MM-DD>_<experiment>_<id>/ with config.yaml, raw/, metrics.json. Never overwritten."""
from __future__ import annotations

import datetime as dt
import json
import secrets
import subprocess
from pathlib import Path

import yaml

RESULTS = Path(__file__).resolve().parents[2] / "results"


def git_sha() -> str | None:
    try:
        return subprocess.check_output(["git", "rev-parse", "--short", "HEAD"], cwd=RESULTS.parent, text=True).strip()
    except Exception:
        return None


def new_run(experiment: str, config: dict) -> Path:
    stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d")
    for _ in range(20):
        d = RESULTS / f"{stamp}_{experiment}_{secrets.token_hex(3)}"
        if not d.exists():
            break
    else:
        raise RuntimeError("could not allocate a run directory")
    (d / "raw").mkdir(parents=True)
    config = dict(config, run_id=d.name, created_utc=dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"), code_git_sha=git_sha())
    (d / "config.yaml").write_text(yaml.safe_dump(config, sort_keys=False))
    return d


def write_json(path: Path, obj) -> None:
    path.write_text(json.dumps(obj, indent=1, ensure_ascii=False))
