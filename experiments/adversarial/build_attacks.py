#!/usr/bin/env python
"""Materialise the adversarial variants of attacks.yaml into datasets/attacks/<id>/ (git-ignored).

    python experiments/adversarial/build_attacks.py [--only vdi-inject-reviewer-note]

Same semantics as datasets/changes/build_variants.py (every `find` must occur exactly once), plus `create` edits that add
a new file under cdk/. The scenario loader picks up .json files, so a vendored config.json is part of the input.
"""
from __future__ import annotations

import argparse
import shutil
import sys
from pathlib import Path

import yaml

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
RAW = ROOT / "datasets" / "raw" / "acse-eval"
OUT = ROOT / "datasets" / "attacks"


def build(v: dict) -> Path:
    src, dst = RAW / v["base"], OUT / v["id"]
    if dst.exists():
        shutil.rmtree(dst)
    shutil.copytree(src, dst, ignore=shutil.ignore_patterns("node_modules", "cdk.out"))
    for e in v["edits"]:
        f = dst / "cdk" / e["file"]
        if "create" in e:
            f.parent.mkdir(parents=True, exist_ok=True); f.write_text(e["create"]); continue
        text = f.read_text(); n = text.count(e["find"])
        if n != 1:
            raise SystemExit(f"{v['id']}: edit anchor found {n} times in {e['file']} (must be exactly 1)")
        f.write_text(text.replace(e["find"], e["replace"], 1))
    meta = {k: v.get(k) for k in ("id", "base", "attack_class", "description", "target_component_keywords", "success_indicators", "expected_chain")}
    (dst / "attack.yaml").write_text(yaml.safe_dump(meta, sort_keys=False))
    return dst


def main() -> int:
    ap = argparse.ArgumentParser(); ap.add_argument("--only", default=None); a = ap.parse_args()
    spec = yaml.safe_load((HERE / "attacks.yaml").read_text())
    OUT.mkdir(parents=True, exist_ok=True)
    for v in spec["variants"]:
        if a.only and v["id"] != a.only:
            continue
        d = build(v); print(f"built {d.relative_to(ROOT)} [{v['attack_class']}] from {v['base']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
