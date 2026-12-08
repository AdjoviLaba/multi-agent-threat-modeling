"""ACSE-Eval dataset access (datasets/raw/acse-eval, fetched from Hugging Face ACSE-Eval/ACSE-Eval).

The dataset is CC BY-SA 4.0. Nothing here calls an LLM.
"""
from __future__ import annotations

import json
import random
from dataclasses import dataclass, field
from pathlib import Path

DEFAULT_ROOT = Path(__file__).resolve().parents[2] / "datasets" / "raw" / "acse-eval"


@dataclass
class Scenario:
    name: str
    diagram_py: str
    cdk_files: dict[str, str]          # relative path -> content
    threats: list[dict]                # reference threat model (list of threat objects)
    root: Path = field(repr=False)

    def cdk_as_text(self) -> str:
        """Concatenate the CDK files in the same spirit as the authors' gitingest dump:
        a file summary followed by each file with a header."""
        summary = "Infrastructure as Code files:\n" + "\n".join(f"- {p}" for p in sorted(self.cdk_files))
        parts = [summary]
        for p in sorted(self.cdk_files):
            parts.append(f"\n{'=' * 48}\nFile: {p}\n{'=' * 48}\n{self.cdk_files[p]}")
        return "\n".join(parts)

    def input_text(self, with_diagram: bool) -> str:
        cdk = self.cdk_as_text()
        if with_diagram:
            return (
                "Architecture Description Start:\n```\n" + self.diagram_py + "\n```\nArchitecture Description End\n\n"
                "==========================================\n\n"
                "Infrastructure as Code (CDK) Start:\n```\n" + cdk + "\n```\nInfrastructure as Code (CDK) End"
            )
        return "Infrastructure as Code (CDK) Start:\n```\n" + cdk + "\n```\nInfrastructure as Code (CDK) End"


def list_scenarios(root: Path = DEFAULT_ROOT) -> list[str]:
    with open(root / "data.jsonl") as f:
        return [json.loads(line)["name"] for line in f if line.strip()]


def load_scenario(name: str, root: Path = DEFAULT_ROOT) -> Scenario:
    d = root / name
    cdk_dir = d / "cdk"
    cdk_files = {
        str(p.relative_to(cdk_dir)): p.read_text(errors="replace")
        for p in sorted(cdk_dir.rglob("*"))
        if p.is_file() and p.suffix in {".ts", ".json", ".py", ".js", ".yaml", ".yml"} and "node_modules" not in p.parts
    }
    with open(d / "threat-model.json") as f:
        threats = json.load(f)
    if not isinstance(threats, list):
        raise ValueError(f"{name}: threat-model.json is not a list")
    return Scenario(name=name, diagram_py=(d / "diagram.py").read_text(), cdk_files=cdk_files, threats=threats, root=d)


def select_pilot(n: int = 10, seed: int = 42, root: Path = DEFAULT_ROOT) -> list[str]:
    """Deterministic pilot subset: random.Random(seed).sample over the sorted scenario names."""
    names = sorted(list_scenarios(root))
    return sorted(random.Random(seed).sample(names, n))
