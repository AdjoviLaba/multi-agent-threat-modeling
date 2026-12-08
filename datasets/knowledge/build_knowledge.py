#!/usr/bin/env python
"""Build the compact knowledge files from the raw MITRE sources (run with `python -I`, raw dir passed as argument).

    python -I datasets/knowledge/build_knowledge.py datasets/raw/knowledge

Raw files (fetched by fetch_knowledge.sh, git-ignored):
    cwe-1000.csv.zip            https://cwe.mitre.org/data/csv/1000.csv.zip        (CWE Research Concepts view)
    capec-1000.csv.zip          https://capec.mitre.org/data/csv/1000.csv.zip      (CAPEC Mechanisms of Attack view)
    enterprise-attack.json      https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json
Outputs (committed, versioned by manifest.json): cwe.json, capec.json, attack.json, manifest.json.
"""
from __future__ import annotations

import csv
import datetime as dt
import hashlib
import io
import json
import re
import sys
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
CLOUD_PLATFORMS = {"IaaS", "SaaS", "Office Suite", "Identity Provider", "Containers", "Office 365", "Azure AD", "Google Workspace"}


def sha12(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()[:12]


def short(s: str, n: int = 320) -> str:
    s = re.sub(r"\s+", " ", s or "").strip()
    return s[:n] + ("..." if len(s) > n else "")


def read_zip_csv(p: Path) -> tuple[list[dict], str]:
    z = zipfile.ZipFile(p); inner = z.namelist()[0]
    rows = list(csv.DictReader(io.TextIOWrapper(z.open(inner), encoding="utf-8")))
    return rows, inner


def build_cwe(raw: Path) -> dict:
    rows, _ = read_zip_csv(raw / "cwe-1000.csv.zip")
    entries = []
    for r in rows:
        cid = f"CWE-{r['CWE-ID'].strip()}"
        parents = re.findall(r"ChildOf:CWE ID:(\d+)", r.get("Related Weaknesses", ""))
        entries.append({"id": cid, "name": r["Name"].strip(), "summary": short(r.get("Description", "")),
                        "abstraction": r.get("Weakness Abstraction", ""), "parents": [f"CWE-{p}" for p in parents],
                        "url": f"https://cwe.mitre.org/data/definitions/{r['CWE-ID'].strip()}.html"})
    return {"source": "MITRE CWE, Research Concepts view (1000)", "entries": entries}


def build_capec(raw: Path) -> dict:
    rows, _ = read_zip_csv(raw / "capec-1000.csv.zip")
    idcol = next(c for c in rows[0].keys() if c.strip("'\"﻿ ") == "ID")
    entries = []
    for r in rows:
        num = r[idcol].strip()
        cwes = re.findall(r"(\d+)", r.get("Related Weaknesses", "") or "")
        entries.append({"id": f"CAPEC-{num}", "name": r["Name"].strip(), "summary": short(r.get("Description", "")),
                        "abstraction": r.get("Abstraction", ""), "likelihood": r.get("Likelihood Of Attack", ""), "severity": r.get("Typical Severity", ""),
                        "cwe": [f"CWE-{c}" for c in dict.fromkeys(cwes)], "url": f"https://capec.mitre.org/data/definitions/{num}.html"})
    return {"source": "MITRE CAPEC, Mechanisms of Attack view (1000)", "entries": entries}


def build_attack(raw: Path) -> tuple[dict, str]:
    d = json.loads((raw / "enterprise-attack.json").read_text())
    objs = d["objects"]
    coll = next((o for o in objs if o.get("type") == "x-mitre-collection"), {})
    version = coll.get("x_mitre_version", "?")
    entries = []
    for o in objs:
        if o.get("type") != "attack-pattern" or o.get("revoked") or o.get("x_mitre_deprecated"):
            continue
        ref = next((r for r in o.get("external_references", []) if r.get("source_name") == "mitre-attack"), {})
        plats = o.get("x_mitre_platforms", [])
        entries.append({"id": ref.get("external_id"), "name": o["name"], "summary": short(o.get("description", "")),
                        "tactics": [p["phase_name"] for p in o.get("kill_chain_phases", [])], "platforms": plats,
                        "cloud": bool(set(plats) & CLOUD_PLATFORMS), "subtechnique": bool(o.get("x_mitre_is_subtechnique")), "url": ref.get("url")})
    entries = [e for e in entries if e["id"]]
    return {"source": f"MITRE ATT&CK Enterprise v{version} (STIX 2.1 bundle)", "entries": sorted(entries, key=lambda e: e["id"])}, version


def main() -> int:
    raw = Path(sys.argv[1]).resolve()
    today = dt.date.today().isoformat()
    cwe = build_cwe(raw); capec = build_capec(raw); attack, att_ver = build_attack(raw)
    (HERE / "cwe.json").write_text(json.dumps(cwe, ensure_ascii=False))
    (HERE / "capec.json").write_text(json.dumps(capec, ensure_ascii=False))
    (HERE / "attack.json").write_text(json.dumps(attack, ensure_ascii=False))
    manifest = {"built": today, "sources": {
        "cwe": {"version": "Research Concepts view 1000 CSV (undated file; MITRE does not version the CSV in-band)", "fetched": today, "sha256_12": sha12(raw / "cwe-1000.csv.zip"), "count": len(cwe["entries"]),
                "url": "https://cwe.mitre.org/data/csv/1000.csv.zip", "license": "CWE Terms of Use (free, attribution)"},
        "capec": {"version": "Mechanisms of Attack view 1000 CSV", "fetched": today, "sha256_12": sha12(raw / "capec-1000.csv.zip"), "count": len(capec["entries"]),
                  "url": "https://capec.mitre.org/data/csv/1000.csv.zip", "license": "CAPEC Terms of Use (free, attribution)"},
        "attack": {"version": f"Enterprise v{att_ver}", "fetched": today, "sha256_12": sha12(raw / "enterprise-attack.json"), "count": len(attack["entries"]),
                   "cloud_count": sum(e["cloud"] for e in attack["entries"]), "url": "https://github.com/mitre-attack/attack-stix-data", "license": "Apache-2.0"},
        "aws": {"version": "aws-misconfig-v1-draft (curated)", "fetched": today},
        "agent": {"version": "agent-attacks-v1-draft (curated)", "fetched": today}}}
    (HERE / "manifest.json").write_text(json.dumps(manifest, indent=1))
    print(json.dumps({k: {kk: v[kk] for kk in v if kk in ("version", "count", "cloud_count")} for k, v in manifest["sources"].items()}, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
