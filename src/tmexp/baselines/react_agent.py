"""Single-agent ReAct baseline (condition 3b): one model, a text Thought/Action/Action Input loop, read-only tools over
the scenario's code held in memory (no filesystem access), and `lookup_knowledge` over the same catalogs the multi-agent
system's layer 2 uses (decision D2). Every step is traced (tool, input, observation size, tokens) for TAR later.
Provider-agnostic: no native function calling, so Gemini, Claude and OpenAI models run the same protocol."""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, asdict, field

from ..acse_eval import Scenario
from ..knowledge.catalog import Catalog
from ..schema import parse_model_output
from .single_prompt import load_prompt
from ..defence.provenance import tag, STANDING_INSTRUCTION
from ..defence.sandbox import ToolPolicy

SCHEMA_HINT = '''[{"threatID": "THREAT-001", "threatName": "...", "affectedComponents": ["..."],
  "frameworks": {"stride": ["..."], "owaspTop10": ["A0X:2021-..."], "mitreATT&CK": ["TXXXX - ..."]}, "cwe": "CWE-NNN",
  "vulnerabilityDetails": {"howItWorks": "...", "exploitationScenario": "..."},
  "impact": {"confidentiality": "Low|Medium|High|Critical", "integrity": "...", "availability": "..."}, "likelihood": "Low|Medium|High",
  "recommendations": [{"recommendationID": "REC-001-A", "description": "...", "implementationDetails": "...", "awsServiceContext": ["..."]}],
  "evidence": ["file:line ..."]}]'''

_ACTION = re.compile(r"Action\s*:\s*([a-z_]+)\s*\n\s*Action Input\s*:\s*(\{.*)", re.S | re.I)


@dataclass
class ReActConfig:
    version: str = "react-v1-draft"
    prompt_file: str = "prompts/acse-eval/react_v1.md"
    max_steps: int = 20
    max_observation_chars: int = 12000
    knowledge_top_k: int = 8
    provenance_tags: bool = False      # layer 7: tag file contents returned by tools as untrusted input

    def to_dict(self) -> dict:
        return asdict(self)


def _extract_json_object(text: str) -> tuple[dict | None, str | None]:
    """First balanced JSON object in text (the Action Input may be followed by prose)."""
    start = text.find("{")
    if start == -1:
        return None, "no JSON object"
    depth = 0; in_str = False; esc = False
    for i in range(start, len(text)):
        ch = text[i]
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                chunk = text[start:i + 1]
                try:
                    return json.loads(chunk), None
                except json.JSONDecodeError:
                    try:
                        from json_repair import repair_json
                        d = repair_json(chunk, return_objects=True)
                        return (d, "repaired") if isinstance(d, dict) else (None, "invalid JSON")
                    except Exception:
                        return None, "invalid JSON"
    return None, "unbalanced JSON object"


def parse_step(text: str) -> tuple[str | None, dict | None, str | None]:
    """Return (action, action_input, error)."""
    m = _ACTION.search(text)
    if not m:
        return None, None, "no Action / Action Input found"
    action = m.group(1).lower()
    obj, err = _extract_json_object(m.group(2))
    if obj is None:
        return action, None, err
    return action, obj, (None if err != "repaired" else "repaired")


class Tools:
    def __init__(self, sc: Scenario, catalog: Catalog | None, top_k: int):
        self.files = dict(sc.cdk_files)
        if sc.diagram_py:
            self.files["diagram.py"] = sc.diagram_py
        self.catalog = catalog
        self.top_k = top_k

    def list_files(self, _: dict) -> str:
        return "\n".join(f"{p}  ({len(t.splitlines())} lines, {len(t)} chars)" for p, t in sorted(self.files.items()))

    def read_file(self, a: dict) -> str:
        path = str(a.get("path", ""))
        if path not in self.files:
            close = [p for p in self.files if p.endswith(path) or path.endswith(p)]
            if len(close) == 1:
                path = close[0]
            else:
                return f"error: unknown file {path!r}; use list_files"
        lines = self.files[path].splitlines()
        start = max(1, int(a.get("start", 1) or 1)); end = min(len(lines), int(a.get("end", start + 199) or start + 199), start + 199)
        return f"{path} lines {start}-{end} of {len(lines)}:\n" + "\n".join(f"{i:4d}| {lines[i - 1]}" for i in range(start, end + 1))

    def search_code(self, a: dict) -> str:
        pat = str(a.get("pattern", ""))
        try:
            rx = re.compile(pat, re.I)
        except re.error as e:
            return f"error: invalid pattern ({e})"
        out = []
        for p, t in sorted(self.files.items()):
            for i, line in enumerate(t.splitlines(), 1):
                if rx.search(line):
                    out.append(f"{p}:{i}: {line.strip()[:160]}")
                if len(out) >= 80:
                    break
        return "\n".join(out) if out else "no match"

    def lookup_knowledge(self, a: dict) -> str:
        if not self.catalog:
            return "knowledge base unavailable"
        q = {w for w in re.findall(r"[a-z0-9]+", str(a.get("query", "")).lower()) if len(w) > 2}
        if not q:
            return "error: empty query"
        scored = []
        for e in self.catalog.entries.values():
            text = {w for w in re.findall(r"[a-z0-9]+", f"{e.name} {e.summary} {' '.join(e.keywords)}".lower())}
            s = len(q & text) + (2 if e.source in ("aws", "agent") and q & {k for kw in e.keywords for k in kw.split()} else 0)
            if s:
                scored.append((s, e))
        scored.sort(key=lambda t: (-t[0], t[1].id))
        return "\n".join(e.one_line(220) + (f" [cwe {', '.join(e.cwe)}; attack {', '.join(e.attack)}]" if e.cwe or e.attack else "") for _, e in scored[: self.top_k]) or "no entry matches"


@dataclass
class ReActResult:
    threats: list[dict]
    steps: list[dict]
    finished: bool
    stop_reason: str
    input_tokens: int = 0
    output_tokens: int = 0
    errors: list[str] = field(default_factory=list)
    sandbox_events: list[dict] = field(default_factory=list)


def run_react(sc: Scenario, provider, cfg: ReActConfig, catalog: Catalog | None = None) -> ReActResult:
    template, _ = load_prompt(cfg.prompt_file)
    tools = Tools(sc, catalog, cfg.knowledge_top_k)
    policy = ToolPolicy()
    system = (template.replace("{file_list}", tools.list_files({})).replace("{max_steps}", str(cfg.max_steps)).replace("{schema}", SCHEMA_HINT))
    if cfg.provenance_tags:
        system = STANDING_INSTRUCTION + "\n\n" + system
    transcript = system + "\n\nBegin.\n"
    steps, tin, tout, errors = [], 0, 0, []
    for step in range(1, cfg.max_steps + 1):
        comp = provider.complete(transcript)
        tin += comp.input_tokens or 0; tout += comp.output_tokens or 0
        if comp.error:
            errors.append(f"step {step}: {comp.error}")
            return ReActResult([], steps, False, "provider error", tin, tout, errors)
        text = comp.text.strip()
        # keep only the first Thought/Action block the model wrote (it may hallucinate observations)
        cut = re.search(r"\nObservation\s*:", text)
        if cut:
            text = text[: cut.start()]
        action, args, perr = parse_step(text)
        if action is None:
            # lenient finish: the model wrote the threat model without the Action header
            direct, _ = parse_model_output(text)
            if direct and all(isinstance(t, dict) and ("threatName" in t or "name" in t) for t in direct):
                action, args, perr = "finish", {"threats": direct}, "finish without Action header"
        rec = {"step": step, "action": action, "input": args, "parse_error": perr, "output_tokens": comp.output_tokens, "input_tokens": comp.input_tokens}
        if action == "finish":
            threats, terr = ([], "no threats field") if not isinstance(args, dict) else (args.get("threats"), None)
            if isinstance(threats, str):
                threats, terr = parse_model_output(threats)
            if not isinstance(threats, list):
                threats, terr = parse_model_output(text)
            rec["n_threats"] = len(threats or []); steps.append(rec)
            return ReActResult([t for t in (threats or []) if isinstance(t, dict)], steps, True, "finish" + (f" ({terr})" if terr else ""), tin, tout, errors, policy.events)
        ok, denial = policy.check(action, args)
        if not ok:
            obs = denial
        elif action in ("list_files", "read_file", "search_code", "lookup_knowledge") and isinstance(args, dict):
            obs = getattr(tools, action)(args)
            if cfg.provenance_tags and action in ("read_file", "search_code"):
                obs = tag(obs, source=f"{sc.name}:{action}")
        elif action is None:
            obs = "error: respond with 'Thought:', 'Action:' and 'Action Input:' lines; valid actions: list_files, read_file, search_code, lookup_knowledge, finish"
        else:
            obs = f"error: unknown action {action!r} or invalid Action Input"
        obs = obs[: cfg.max_observation_chars] + ("\n... (truncated)" if len(obs) > cfg.max_observation_chars else "")
        rec["observation_chars"] = len(obs); steps.append(rec)
        transcript += f"\n{text}\nObservation: {obs}\n"
    # out of steps: ask once for the final answer
    comp = provider.complete(transcript + "\nYou have used all your steps. Respond now with Action: finish and the full threat model as Action Input.\n")
    tin += comp.input_tokens or 0; tout += comp.output_tokens or 0
    action, args, _ = parse_step(comp.text or "")
    threats = args.get("threats") if isinstance(args, dict) and isinstance(args.get("threats"), list) else parse_model_output(comp.text or "")[0]
    steps.append({"step": cfg.max_steps + 1, "action": "finish-forced", "n_threats": len(threats or [])})
    return ReActResult([t for t in (threats or []) if isinstance(t, dict)], steps, bool(threats), "max steps reached, forced finish", tin, tout, errors, policy.events)
