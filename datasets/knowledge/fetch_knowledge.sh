#!/usr/bin/env bash
# Fetch the raw MITRE sources into datasets/raw/knowledge (git-ignored), then build the compact files.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
RAW="$ROOT/datasets/raw/knowledge"; mkdir -p "$RAW"
curl -sSL --max-time 120 -o "$RAW/cwe-1000.csv.zip"   https://cwe.mitre.org/data/csv/1000.csv.zip
curl -sSL --max-time 120 -o "$RAW/capec-1000.csv.zip" https://capec.mitre.org/data/csv/1000.csv.zip
curl -sSL --max-time 300 -o "$RAW/enterprise-attack.json" https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json
python -I "$ROOT/datasets/knowledge/build_knowledge.py" "$RAW"
