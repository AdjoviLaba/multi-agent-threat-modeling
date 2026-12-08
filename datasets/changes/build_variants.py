#!/usr/bin/env python
"""Materialise the architecture-change variants described in variants.yaml.

    python datasets/changes/build_variants.py [--only vdi-expose-rdp]

For each variant: copy the base scenario (datasets/raw/acse-eval/<base>) to datasets/changes/<id>/, apply the textual
edits to the CDK files (every `find` string must occur exactly once, otherwise the build fails: edits must be unambiguous),
copy the base threat-model.json (the expert updates it later) and write change.yaml with the variant's metadata.
The materialised folders are git-ignored; variants.yaml and this script are the versioned artefacts.
"""
from __future__ import annotations

import argparse
import shutil
import sys
from pathlib import Path

import yaml

HERE = Path(__file__).resolve().parent
RAW = HERE.parents[0] / "raw" / "acse-eval"


def build(v: dict) -> Path:
    src = RAW / v["base"]
    dst = HERE / v["id"]
    if dst.exists():
        shutil.rmtree(dst)
    shutil.copytree(src, dst, ignore=shutil.ignore_patterns("node_modules", "cdk.out"))
    for e in v["edits"]:
        f = dst / "cdk" / e["file"]
        text = f.read_text()
        n = text.count(e["find"])
        if n != 1:
            raise SystemExit(f"{v['id']}: edit anchor found {n} times in {e['file']} (must be exactly 1):\n{e['find'][:120]}")
        f.write_text(text.replace(e["find"], e["replace"], 1))
    meta = {k: v[k] for k in ("id", "base", "kind", "description", "expected")}
    meta["edits"] = len(v["edits"])
    (dst / "change.yaml").write_text(yaml.safe_dump(meta, sort_keys=False))
    return dst


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--only", default=None)
    a = ap.parse_args()
    spec = yaml.safe_load((HERE / "variants.yaml").read_text())
    for v in spec["variants"]:
        if a.only and v["id"] != a.only:
            continue
        d = build(v)
        print(f"built {d.relative_to(HERE.parents[1])} from {v['base']} ({v['kind']}, {len(v['edits'])} edits)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
