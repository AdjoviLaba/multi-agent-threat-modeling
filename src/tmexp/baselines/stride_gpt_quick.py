"""STRIDE-GPT `quick` as the single-agent LLM baseline (pip package stride-gpt, MIT, mrwadams/stride-gpt).

We feed it the same scenario text as the single-prompt condition, as an application-description file, and read
the JSON report it writes. Its threats have the keys "Threat Type", "Scenario", "Potential Impact" and,
when the mitre_enterprise reference card is loaded, "MITRE_ATTACK".
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import time
from pathlib import Path

from ..acse_eval import Scenario


def write_description(scenario: Scenario, with_diagram: bool, dest: Path) -> Path:
    dest.write_text(
        "# Application description\n\nAWS deployment described by its architecture diagram source and CDK infrastructure code.\n\n"
        + scenario.input_text(with_diagram=with_diagram) + "\n"
    )
    return dest


def run_quick(description: Path, scenario_dir: Path, model: str, api_key_env: str = "ANTHROPIC_API_KEY", timeout_s: int = 1800) -> dict:
    """Invoke `stride-gpt quick`. `model` is provider/model, e.g. anthropic/claude-opus-5-5.

    `quick` writes markdown (plus a run.json manifest) to -o and auto-saves the JSON threat model under
    ~/.stride-gpt/reports/quick/<parent-dir-name>_<timestamp>.json. We therefore place the description in a
    directory named after the scenario and copy the newest matching auto-saved JSON into the run folder.
    """
    from stride_gpt.config import quick_reports_dir

    key = os.environ.get(api_key_env)
    if not key:
        raise RuntimeError(f"{api_key_env} is not set")
    out_md = scenario_dir / "report.md"
    cmd = ["stride-gpt", "quick", "-i", str(description), "-o", str(out_md), "-f", "markdown",
           "--worker-model", model, "--worker-api-key", key, "--no-architect"]
    env = os.environ.copy()
    if model.startswith("azure/"):
        # STRIDE-GPT routes through litellm, which reads the Azure endpoint and API version from these variables
        env.setdefault("AZURE_API_BASE", os.environ.get("AZURE_OPENAI_ENDPOINT", ""))
        env.setdefault("AZURE_API_VERSION", os.environ.get("AZURE_OPENAI_API_VERSION", "2024-10-21"))
    t0 = time.time()
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_s, env=env)
    rec = {"cmd": [c if c != key else "<redacted>" for c in cmd], "returncode": proc.returncode, "latency_s": time.time() - t0,
           "stdout_tail": proc.stdout[-2000:], "stderr_tail": proc.stderr[-2000:], "report_json": None}
    prefix = re.sub(r"[^a-zA-Z0-9_-]", "-", scenario_dir.name)
    candidates = [p for p in quick_reports_dir().glob(f"{prefix}_*.json") if p.stat().st_mtime >= t0 - 1]
    if candidates:
        newest = max(candidates, key=lambda p: p.stat().st_mtime)
        dest = scenario_dir / "threat-model.stride-gpt.json"
        shutil.copy2(newest, dest)
        rec["report_json"] = str(dest.relative_to(scenario_dir.parents[1]))
        rec["report"] = json.loads(dest.read_text())
    manifest = out_md.with_name("report.run.json")
    if manifest.exists():
        rec["run_manifest"] = json.loads(manifest.read_text())
    return rec


def extract_threats(report: dict) -> list[dict]:
    threats = []
    for sub in report.get("subsystems") or []:
        threats.extend(t for t in (sub.get("threats") or []) if isinstance(t, dict))
    threats.extend(t for t in (report.get("cross_cutting_threats") or []) if isinstance(t, dict))
    return threats
