"""Single-prompt baseline: one LLM call per scenario with a versioned prompt template."""
from __future__ import annotations

import hashlib
from pathlib import Path

from ..acse_eval import Scenario

ROOT = Path(__file__).resolve().parents[3]


def load_prompt(rel_path: str) -> tuple[str, str]:
    """Return (template_without_provenance_comment, sha256 of the file)."""
    raw = (ROOT / rel_path).read_text()
    body = raw.split("-->", 1)[1].lstrip("\n") if raw.startswith("<!--") else raw
    return body, hashlib.sha256(raw.encode()).hexdigest()[:12]


def build_prompt(template: str, scenario: Scenario, with_diagram: bool) -> str:
    # The authors' templates use the literal placeholder {prompt}; never .format() the template (it contains braces).
    return template.replace("{prompt}", scenario.input_text(with_diagram=with_diagram))
