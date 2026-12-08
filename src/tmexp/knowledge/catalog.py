"""Uniform knowledge entries from five sources (datasets/knowledge/):

  cwe.json                        compact subset built by build_knowledge.py from the MITRE CWE "Research Concepts" CSV
  capec.json                      compact subset of MITRE CAPEC "Mechanisms of Attack"
  attack.json                     all ATT&CK Enterprise techniques (cloud flag per entry) from the STIX bundle
  aws_misconfiguration_catalog.yaml   curated, draft (see file header)
  agent_attack_taxonomy.yaml          curated, draft (see file header)

`manifest.json` records source versions, fetch dates and hashes. Nothing here calls an LLM.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field, asdict
from pathlib import Path

import yaml

KNOWLEDGE_DIR = Path(__file__).resolve().parents[3] / "datasets" / "knowledge"


@dataclass
class Entry:
    id: str
    source: str                  # cwe | capec | attack | aws | agent
    name: str
    summary: str
    node_types: list[str] = field(default_factory=list)
    keywords: list[str] = field(default_factory=list)
    stride: list[str] = field(default_factory=list)
    cwe: list[str] = field(default_factory=list)
    attack: list[str] = field(default_factory=list)
    capec: list[str] = field(default_factory=list)
    platforms: list[str] = field(default_factory=list)
    tactics: list[str] = field(default_factory=list)
    url: str | None = None

    def to_dict(self) -> dict:
        return asdict(self)

    def one_line(self, max_chars: int = 160) -> str:
        s = self.summary.replace("\n", " ").strip()
        return f"{self.id} {self.name}: {s[:max_chars]}{'...' if len(s) > max_chars else ''}"


class Catalog:
    def __init__(self, root: Path = KNOWLEDGE_DIR):
        self.root = root
        self.entries: dict[str, Entry] = {}
        self.manifest: dict = json.loads((root / "manifest.json").read_text()) if (root / "manifest.json").exists() else {}
        self._load_yaml("aws_misconfiguration_catalog.yaml", "aws")
        self._load_yaml("agent_attack_taxonomy.yaml", "agent")
        self._load_json("cwe.json", "cwe")
        self._load_json("capec.json", "capec")
        self._load_json("attack.json", "attack")

    def _load_yaml(self, name: str, source: str) -> None:
        p = self.root / name
        if not p.exists():
            return
        d = yaml.safe_load(p.read_text())
        for e in d.get("entries", []):
            self.entries[e["id"]] = Entry(id=e["id"], source=source, name=e.get("name") or e.get("service") or e["id"], summary=e.get("pattern", ""),
                                          node_types=list(e.get("node_types", [])), keywords=[str(k).lower() for k in e.get("keywords", [])],
                                          stride=list(e.get("stride", [])), cwe=list(e.get("cwe", [])), attack=list(e.get("attack", [])),
                                          url=e.get("source") if isinstance(e.get("source"), str) else None)

    def _load_json(self, name: str, source: str) -> None:
        p = self.root / name
        if not p.exists():
            return
        for e in json.loads(p.read_text()).get("entries", []):
            self.entries[e["id"]] = Entry(id=e["id"], source=source, name=e.get("name", ""), summary=e.get("summary", ""),
                                          node_types=list(e.get("node_types", [])), keywords=[str(k).lower() for k in e.get("keywords", [])],
                                          stride=list(e.get("stride", [])), cwe=list(e.get("cwe", [])), attack=list(e.get("attack", [])),
                                          capec=list(e.get("capec", [])), platforms=list(e.get("platforms", [])), tactics=list(e.get("tactics", [])),
                                          url=e.get("url"))

    def by_source(self, source: str) -> list[Entry]:
        return [e for e in self.entries.values() if e.source == source]

    def get(self, eid: str) -> Entry | None:
        return self.entries.get(eid)

    def versions(self) -> dict:
        return {k: {kk: v.get(kk) for kk in ("version", "fetched", "sha256_12", "count")} for k, v in self.manifest.get("sources", {}).items()}


def entries_from_update(update: dict) -> list[Entry]:
    """Entries of one landscape update (datasets/knowledge/landscape_updates.yaml), tagged source="update"."""
    out = []
    for e in update.get("entries", []):
        out.append(Entry(id=e["id"], source="update", name=e.get("name") or e.get("service") or e["id"], summary=e.get("pattern", ""),
                         node_types=list(e.get("node_types", [])), keywords=[str(k).lower() for k in e.get("keywords", [])],
                         stride=list(e.get("stride", [])), cwe=list(e.get("cwe", [])), attack=list(e.get("attack", [])),
                         url=e.get("source") if isinstance(e.get("source"), str) else None))
    return out


def load_landscape_update(update_id: str, root: Path = KNOWLEDGE_DIR) -> dict:
    d = yaml.safe_load((root / "landscape_updates.yaml").read_text())
    for u in d.get("updates", []):
        if u["id"] == update_id:
            return u
    raise KeyError(f"landscape update {update_id!r} not found")
