"""Normalisation of threat objects (reference or generated) into one flat shape.

Generated outputs may deviate from the ACSE-Eval JSON schema; this module is tolerant and
records what it could not parse instead of failing.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field, asdict
from typing import Any

STRIDE = ["spoofing", "tampering", "repudiation", "information disclosure", "denial of service", "elevation of privilege"]
_STRIDE_ALIASES = {
    "s": "spoofing", "t": "tampering", "r": "repudiation", "i": "information disclosure",
    "d": "denial of service", "e": "elevation of privilege", "dos": "denial of service",
    "info disclosure": "information disclosure", "privilege escalation": "elevation of privilege",
    "eop": "elevation of privilege", "tamper": "tampering", "spoof": "spoofing", "disclosure": "information disclosure",
    "privilege escalation (eop)": "elevation of privilege",
}


def norm_stride(label: Any) -> str | None:
    s = str(label).strip().lower()
    s = re.sub(r"\s+", " ", s)
    if s in STRIDE:
        return s
    if s in _STRIDE_ALIASES:
        return _STRIDE_ALIASES[s]
    for c in STRIDE:  # "Information Disclosure (I)" etc.
        if c in s:
            return c
    return None


def norm_text(s: Any) -> str:
    return re.sub(r"[^a-z0-9 ]+", " ", str(s).lower()).strip()


def norm_component(s: Any) -> str:
    """Lower-case, strip 'aws'/'amazon' prefixes and punctuation so 'AWS Lambda' == 'Lambda function'... no:
    we keep words, only drop vendor prefixes and whitespace noise."""
    t = norm_text(s)
    t = re.sub(r"\b(aws|amazon)\b", " ", t)
    return re.sub(r"\s+", " ", t).strip()


_CWE_RE = re.compile(r"cwe[-\s]?(\d+)", re.I)
_MITRE_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")
_OWASP_RE = re.compile(r"\bA(\d{1,2}):?(?:20\d{2})?\b", re.I)


@dataclass
class Threat:
    id: str
    name: str
    components: list[str]
    stride: list[str]
    cwe: list[str]
    owasp: list[str]
    mitre: list[str]
    text: str                      # name + descriptions, for similarity
    recommendations: list[str] = field(default_factory=list)
    raw: dict = field(default_factory=dict, repr=False)

    def to_dict(self) -> dict:
        d = asdict(self)
        d.pop("raw", None)
        return d


def _as_list(x: Any) -> list:
    if x is None:
        return []
    if isinstance(x, list):
        return x
    if isinstance(x, str):
        return [p.strip() for p in re.split(r"[;,]", x) if p.strip()]
    return [x]


def normalise_threat(t: dict, idx: int) -> Threat:
    fw = t.get("frameworks") if isinstance(t.get("frameworks"), dict) else {}
    stride = sorted({s for s in (norm_stride(x) for x in _as_list(fw.get("stride") or t.get("stride") or t.get("strideCategory") or t.get("Threat Type"))) if s})
    cwe = sorted({f"CWE-{m.group(1)}" for v in _as_list(t.get("cwe") or fw.get("cwe")) for m in _CWE_RE.finditer(str(v))})
    mitre = sorted({m.group(0).upper() for v in _as_list(fw.get("mitreATT&CK") or fw.get("mitre") or t.get("mitreATT&CK") or t.get("mitre") or t.get("MITRE_ATTACK")) for m in _MITRE_RE.finditer(str(v))})
    owasp = sorted({f"A{int(m.group(1)):02d}" for v in _as_list(fw.get("owaspTop10") or fw.get("owasp") or t.get("owaspTop10")) for m in _OWASP_RE.finditer(str(v))})
    comps = [norm_component(c) for c in _as_list(t.get("affectedComponents") or t.get("affected_components") or t.get("components")) if norm_component(c)]
    vd = t.get("vulnerabilityDetails") if isinstance(t.get("vulnerabilityDetails"), dict) else {}
    # STRIDE-GPT quick output uses "Threat Type" / "Scenario" / "Potential Impact" and has no component list
    text_parts = [t.get("threatName") or t.get("name") or t.get("title") or "", t.get("description") or "",
                  vd.get("howItWorks") or "", vd.get("exploitationScenario") or "", t.get("attackerPerspective") or "",
                  t.get("Scenario") or "", t.get("Potential Impact") or ""]
    recs = []
    for r in _as_list(t.get("recommendations") or t.get("mitigations")):
        if isinstance(r, dict):
            recs.append(" ".join(str(r.get(k, "")) for k in ("description", "implementationDetails", "mitigation") if r.get(k)))
        else:
            recs.append(str(r))
    return Threat(
        id=str(t.get("threatID") or t.get("id") or f"T{idx:03d}"),
        name=str(t.get("threatName") or t.get("name") or t.get("title") or (t.get("Scenario") or "")[:120]),
        components=sorted(set(comps)), stride=stride, cwe=cwe, owasp=owasp, mitre=mitre,
        text=norm_text(" ".join(str(p) for p in text_parts)), recommendations=recs, raw=t,
    )


def parse_model_output(text: str) -> tuple[list[dict], str | None]:
    """Extract a JSON list of threats from raw model text. Returns (threats, error).

    Strict json.loads first; if every candidate fails, a lenient repair (json_repair) is attempted and the
    returned error string then starts with "repaired:" so runs can count how often repair was needed."""
    s = text.strip()
    m = re.search(r"```(?:json)?\s*(.*?)```", s, re.S)
    candidates = [m.group(1)] if m else []
    candidates.append(s)
    i, j = s.find("["), s.rfind("]")
    if i != -1 and j > i:
        candidates.append(s[i:j + 1])
    def _unwrap(data):
        if isinstance(data, dict):
            for k in ("threats", "threatModel", "threat_model"):
                if isinstance(data.get(k), list):
                    return data[k]
        return data

    for c in candidates:
        try:
            data = _unwrap(json.loads(c))
        except json.JSONDecodeError:
            continue
        if isinstance(data, list):
            return [x for x in data if isinstance(x, dict)], None
    # lenient fallback
    try:
        from json_repair import repair_json
        for c in candidates:
            data = _unwrap(repair_json(c, return_objects=True))
            if isinstance(data, list) and data:
                return [x for x in data if isinstance(x, dict)], "repaired: strict JSON parse failed, json_repair used"
    except Exception as e:  # pragma: no cover
        return [], f"no JSON list of threats found in model output (repair failed: {e})"
    return [], "no JSON list of threats found in model output"
