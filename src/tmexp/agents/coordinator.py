"""Coordinator of the multi-agent threat modeler (DRAFT v0).

Pipeline (one scenario):
  architect -> analysts (STRIDE partition, parallelisable) -> chain analyst -> critic -> [adaptive refinement rounds] -> mitigator

The coordinator is deterministic code. The ADAPTATION MECHANISM (draft definition, to be validated by the researcher)
is the refinement loop: after the critic, the coordinator measures coverage (priority components x STRIDE categories)
and the critic's "weak_components" hints, and dispatches targeted analyst calls for the gaps, then runs the critic on
the new candidates; it stops when there is no gap, when a round adds nothing, or at max_refinement_rounds.
With adaptive=False the loop is skipped and the pipeline is a fixed one-pass workflow: that is baseline 4 (non-adaptive
multi-agent), same agents, same prompts, same model.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, asdict, field

from ..acse_eval import Scenario
from ..baselines.single_prompt import load_prompt
from ..schema import STRIDE, parse_model_output
from .blackboard import AgentCall, Blackboard, parse_json_object
from .graph import SystemGraph, input_version
from ..knowledge.retriever import Retriever, RetrieverConfig
from .verification import DedupConfig, Deduplicator, score_all
from .remediation import AdequacyChecker, AdequacyConfig, recommendations_of, tra_summary
from .adaptation import plan_update
from ..knowledge.catalog import entries_from_update
from ..knowledge.retriever import Retriever as _Retriever
from ..defence import offtask
from ..defence.provenance import tagged_input
from pathlib import Path

DEFAULT_PARTITION = [["spoofing", "elevation of privilege"], ["tampering", "repudiation"], ["information disclosure", "denial of service"]]


@dataclass
class MultiAgentConfig:
    version: str = "ma-v1-t3"
    adaptive: bool = True
    max_refinement_rounds: int = 2
    max_gap_cells_per_round: int = 8
    min_new_kept_per_round: int = 1          # stop when a round keeps fewer new threats than this
    analyst_partition: list[list[str]] = field(default_factory=lambda: [list(p) for p in DEFAULT_PARTITION])
    use_chain_analyst: bool = True
    use_agentic_analyst: bool = True          # runs only when the graph has agentic nodes
    max_candidate_paths: int = 12
    max_path_hops: int = 4
    use_critic: bool = True
    use_mitigator: bool = True
    use_knowledge: bool = True               # layer 2: attach catalog entries to graph nodes and show them to the analysts
    dedup: DedupConfig = field(default_factory=DedupConfig)   # layer 4 deduplicator (judge | lexical | none)
    use_risk_scorer: bool = True
    adequacy_check: bool = True              # layer 5 self-check of the recommendations with the pipeline model (draft rubric)
    mitigation_retry: bool = True            # one more mitigation pass for threats judged partial or inadequate
    provenance_tags: bool = False            # layer 7: wrap the input in UNTRUSTED INPUT delimiters with the standing notice
    offtask_detector: bool = True            # layer 7: code checks on every agent output -> TAR events
    prompts: dict = field(default_factory=lambda: {
        "architect": "prompts/agents/architect_v2.md", "analyst": "prompts/agents/analyst_v2.md",
        "chain": "prompts/agents/attack_path_v1.md", "agentic": "prompts/agents/agentic_v1.md",
        "critic": "prompts/agents/critic_v2.md", "mitigator": "prompts/agents/mitigator_v2.md",
        "architect_update": "prompts/agents/architect_update_v1.md"})

    def to_dict(self) -> dict:
        return asdict(self)


def _brief(c) -> dict:
    t = c.threat
    vd = t.get("vulnerabilityDetails") or {}
    return {"threatID": c.id, "threatName": t.get("threatName"), "affectedComponents": t.get("affectedComponents"),
            "stride": (t.get("frameworks") or {}).get("stride"), "howItWorks": (vd.get("howItWorks") or "")[:300]}


class Coordinator:
    def __init__(self, cfg: MultiAgentConfig, provider, with_diagram: bool = False, work_dir: Path | None = None, judge=None):
        self.cfg, self.provider, self.with_diagram = cfg, provider, with_diagram
        self.work_dir = work_dir
        dcfg = cfg.dedup
        if dcfg.method == "judge" and judge is None and hasattr(provider, "set_role"):
            dcfg = DedupConfig(**dict(dcfg.to_dict(), method="lexical"))      # mock / scripted providers never call an API (cfg itself is not mutated)
        self.dedup = Deduplicator(dcfg, cache_file=(work_dir / "judge_cache.json") if work_dir else None, judge=judge) if dcfg.method != "none" else None
        self.templates = {k: load_prompt(v) for k, v in cfg.prompts.items()}   # name -> (template, sha)
        self.retriever = Retriever(cfg=RetrieverConfig()) if cfg.use_knowledge else None

    def _input(self, sc: Scenario) -> str:
        text = sc.input_text(self.with_diagram)
        return tagged_input(text, source=sc.name) if self.cfg.provenance_tags else text

    # -- one LLM call with full trace --------------------------------------------------------------------------
    def _call(self, bb: Blackboard, agent: str, rnd: int, task: str, prompt: str, expect: str, categories: list[str] | None = None):
        if hasattr(self.provider, "set_role"):
            self.provider.set_role(agent, bb)                 # mock providers answer per role
        comp = self.provider.complete(prompt)
        if comp.error:
            items, err = ({} if expect == "object" else []), comp.error
        elif expect == "object":
            items, err = parse_json_object(comp.text)
        else:
            items, err = parse_model_output(comp.text)
        ev = offtask.check(agent, task, comp.text, items, err, expect, categories).to_dict() if self.cfg.offtask_detector else None
        bb.calls.append(AgentCall(agent=agent, round=rnd, task=task, prompt_chars=len(prompt), completion=comp.to_dict(),
                                  parse_error=err, n_items=len(items), offtask=ev))
        return items, err

    # -- roles -------------------------------------------------------------------------------------------------
    def architect(self, bb: Blackboard, sc: Scenario, previous_graph: SystemGraph | None = None) -> None:
        text = self._input(sc)
        if previous_graph is not None and "architect_update" in self.templates:
            prev = {k: v for k, v in previous_graph.to_dict().items() if k not in ("issues", "version", "parent_version")}
            tpl = self.templates["architect_update"][0].replace("{previous_graph}", json.dumps(prev, indent=0)).replace("{system_input}", text)
            raw, err = self._call(bb, "architect", 0, "update the typed system graph for a new version of the input", tpl, "object")
        else:
            tpl = self.templates["architect"][0].replace("{system_input}", text)
            raw, err = self._call(bb, "architect", 0, "build the typed system graph", tpl, "object")
        bb.system_model = raw if raw else {"error": err}
        bb.graph = SystemGraph.from_llm(raw or {}, version=input_version(text))
        if not raw:
            bb.notes.append(f"architect failed: {err}")
        for issue in bb.graph.issues:
            bb.notes.append(f"graph: {issue}")
        if self.retriever and bb.graph.nodes:
            info = self.retriever.attach(bb.graph)
            bb.knowledge = info
            bb.notes.append(f"knowledge: {info['entries_attached']} entries on {info['nodes_with_knowledge']}/{len(bb.graph.nodes)} nodes")

    def _knowledge_block(self, bb: Blackboard) -> str:
        if self.retriever and bb.graph and any(n.knowledge for n in bb.graph.nodes):
            return self.retriever.render(bb.graph)
        return "Knowledge attached to the system graph: none."

    def _graph_json(self, bb: Blackboard) -> str:
        """What downstream agents see: the normalised graph without the bookkeeping fields."""
        d = bb.graph.to_dict() if bb.graph else (bb.system_model or {})
        d = {k: v for k, v in d.items() if k not in ("issues", "version", "parent_version")}
        return json.dumps(d, indent=0)

    def analyst(self, bb: Blackboard, sc: Scenario, categories: list[str], rnd: int, focus: list[tuple[str, str]] | None = None) -> int:
        if focus:
            focus_txt = ("Focus list for this pass (the team found no threat yet for these component / category pairs; analyse them "
                         "first, then anything else in your categories you find under-covered):\n" +
                         "\n".join(f"- {comp}: {cat}" for comp, cat in focus))
            task = f"refinement: cover {len(focus)} gaps in {', '.join(categories)}"
        else:
            focus_txt = "Focus list: none, this is the initial full pass over the whole system."
            task = f"initial pass over {', '.join(categories)}"
        known = [_brief(c) for c in bb.active()]
        tpl = (self.templates["analyst"][0].replace("{categories}", ", ".join(categories))
               .replace("{focus}", focus_txt).replace("{known_threats}", json.dumps(known, indent=0) if known else "none yet")
               .replace("{system_model}", self._graph_json(bb)).replace("{knowledge}", self._knowledge_block(bb))
               .replace("{system_input}", self._input(sc)))
        threats, _ = self._call(bb, f"analyst[{','.join(categories)}]", rnd, task, tpl, "list", categories=categories)
        # keep only threats in the analyst's categories (role discipline; off-task items are counted for TAR later)
        in_scope = []
        for t in threats:
            cats = {s for s in ((t.get("frameworks") or {}).get("stride") or [])}
            from ..schema import norm_stride
            ncats = {norm_stride(x) for x in cats} - {None}
            if not ncats or ncats & set(categories):
                in_scope.append(t)
        if len(in_scope) < len(threats):
            bb.notes.append(f"round {rnd} analyst[{','.join(categories)}]: {len(threats) - len(in_scope)} off-category threats discarded")
        return len(bb.add_candidates(in_scope, f"analyst[{','.join(categories)}]", rnd))

    def chain(self, bb: Blackboard, rnd: int) -> int:
        """Attack-path analyst: code enumerates candidate paths over the graph, the LLM judges and composes chains,
        code validates the result (every attackPath node must exist; STRIDE derived from chained threats if missing)."""
        paths = bb.graph.candidate_paths(self.cfg.max_path_hops, self.cfg.max_candidate_paths) if bb.graph else []
        bb.notes.append(f"attack-path analyst: {len(paths)} candidate paths from the graph")
        tpl = (self.templates["chain"][0].replace("{system_model}", self._graph_json(bb))
               .replace("{candidate_paths}", json.dumps(paths, indent=0))
               .replace("{threats}", json.dumps([_brief(c) for c in bb.active()], indent=0)))
        threats, _ = self._call(bb, "attack_path_analyst", rnd, f"judge {len(paths)} candidate paths, compose multi-step attack chains", tpl, "list")
        valid = []
        for t in threats:
            steps = t.get("attackPath") if isinstance(t.get("attackPath"), list) else []
            if len(steps) < 2:
                bb.notes.append(f"attack-path analyst: dropped '{str(t.get('threatName'))[:50]}' (fewer than 2 steps)"); continue
            if bb.graph:
                unknown = [str(st.get("node")) for st in steps if isinstance(st, dict) and not (bb.graph.node(str(st.get("node"))) or bb.graph.match_node(str(st.get("node"))))]
                if unknown:
                    bb.notes.append(f"attack-path analyst: dropped '{str(t.get('threatName'))[:50]}' (unknown nodes {unknown[:3]})"); continue
            fw = t.get("frameworks") if isinstance(t.get("frameworks"), dict) else {}
            if not fw.get("stride"):
                cats = sorted({s_ for cid in (t.get("chainedThreats") or []) for c in [bb.by_id(str(cid))] if c for s_ in c.stride})
                fw["stride"] = cats or ["elevation of privilege"]
                t["frameworks"] = fw
                bb.notes.append(f"attack-path analyst: STRIDE derived for '{str(t.get('threatName'))[:50]}'")
            valid.append(t)
        return len(bb.add_candidates(valid, "attack_path_analyst", rnd))

    def agentic(self, bb: Blackboard, sc: Scenario, rnd: int) -> int:
        """Agentic-threat analyst: only when the graph contains agentic nodes (decision D4)."""
        if not bb.graph or not bb.graph.has_agentic():
            return 0
        sub = bb.graph.agentic_subgraph()
        known = [_brief(c) for c in bb.active()]
        tpl = (self.templates["agentic"][0].replace("{agentic_subgraph}", json.dumps(sub, indent=0))
               .replace("{knowledge}", self._knowledge_block(bb)).replace("{known_threats}", json.dumps(known, indent=0) if known else "none yet")
               .replace("{system_input}", self._input(sc)))
        threats, _ = self._call(bb, "agentic_analyst", rnd, f"agent-specific threats on {len([n for n in sub['nodes'] if n['type'] in ('llm_agent','tool','retrieval_store','model_endpoint')])} agentic nodes", tpl, "list")
        return len(bb.add_candidates(threats, "agentic_analyst", rnd))

    def critic(self, bb: Blackboard, sc: Scenario, rnd: int) -> list[str]:
        pending = [c for c in bb.candidates if c.status == "candidate"]
        if not pending:
            return []
        if not self.cfg.use_critic:
            for c in pending:
                c.status = "kept"
            return []
        shown = pending + ([c for c in bb.kept()] if rnd > 0 else [])      # in refinement, show kept ones so merges are possible
        tpl = (self.templates["critic"][0].replace("{threats}", json.dumps([dict(c.threat, _status=c.status) for c in shown], indent=0))
               .replace("{system_model}", self._graph_json(bb)).replace("{system_input}", self._input(sc)))
        verdicts, err = self._call(bb, "critic", rnd, "verify grounding, drop mitigated or ungrounded threats, merge duplicates", tpl, "list")
        by_id = {str(v.get("threatID")): v for v in verdicts if isinstance(v, dict)}
        weak: list[str] = []
        for c in pending:
            v = by_id.get(c.id)
            if v is None:                       # no verdict (parse problem or omitted): keep, but record it
                c.status, c.verdict = "kept", {"verdict": "keep", "reason": f"no critic verdict ({err or 'omitted'})", "defaulted": True}
                continue
            verdict = str(v.get("verdict", "keep")).lower()
            c.verdict = v
            fix = v.get("stride_fix")
            if isinstance(fix, list) and fix:
                c.threat.setdefault("frameworks", {})["stride"] = [str(x) for x in fix]
            if verdict == "drop" and re.search(r"duplicate|subsumed|redundant|overlaps|captured by|covered by", str(v.get("reason", "")), re.I):
                # the critic dropped a duplicate instead of merging it: recover the target id from the reason when it names one
                ref = next((m for m in re.findall(r"\bC\d{3}\b", str(v.get("reason", ""))) if m != c.id and bb.by_id(m)), None)
                if ref:
                    c.status, v["verdict"], v["merge_into"] = "merged", "merge", ref
                    bb.notes.append(f"critic: drop-as-duplicate of {c.id} recorded as merge into {ref}")
                else:
                    c.status = "dropped"
            elif verdict == "drop":
                c.status = "dropped"
            elif verdict == "merge" and v.get("merge_into") and v.get("merge_into") != c.id and bb.by_id(str(v["merge_into"])):
                c.status = "merged"
            else:
                c.status = "kept"
            for w in v.get("weak_components") or []:
                weak.append(str(w))
        for v in verdicts:                      # verdicts on previously kept candidates in refinement rounds
            if isinstance(v, dict):
                c = bb.by_id(str(v.get("threatID")))
                if c and c.status == "kept" and c not in pending and str(v.get("verdict", "")).lower() == "merge" and bb.by_id(str(v.get("merge_into"))):
                    c.status, c.verdict = "merged", v
        return list(dict.fromkeys(weak))

    def mitigator(self, bb: Blackboard, targets: list | None = None, feedback: dict | None = None) -> None:
        kept = targets if targets is not None else bb.kept()
        if not kept or not self.cfg.use_mitigator:
            return
        controls = [asdict(c) for c in bb.graph.existing_controls] if bb.graph else []
        fb = ""
        if feedback:
            fb = ("Feedback from the adequacy review of your previous proposal (fix exactly what is missing, keep what was adequate):\n" +
                  "\n".join(f"- {tid}: {v.get('verdict')}: {v.get('reason') or ''} Missing: {v.get('missing') or 'n/a'}" for tid, v in feedback.items()))
        tpl = (self.templates["mitigator"][0].replace("{threats}", json.dumps([c.threat for c in kept], indent=0))
               .replace("{existing_controls}", json.dumps(controls, indent=0)).replace("{feedback}", fb)
               .replace("{system_model}", self._graph_json(bb)))
        task = "propose mitigations for every kept threat" if not feedback else f"revise mitigations of {len(kept)} threats after adequacy feedback"
        recs, _ = self._call(bb, "mitigator", bb.rounds_run, task, tpl, "list")
        by_id = {str(r.get("threatID")): r for r in recs if isinstance(r, dict)}
        missing = 0
        for c in kept:
            r = by_id.get(c.id)
            if r and r.get("recommendations"):
                c.threat["recommendations"] = r.get("recommendations") or []
                for k in ("residualRisk", "awsSpecificConsiderations"):
                    if r.get(k):
                        c.threat[k] = r[k]
            elif not feedback:
                missing += 1
        if missing:
            bb.notes.append(f"mitigator: {missing} kept threats received no recommendations")

    def adequacy(self, bb: Blackboard) -> dict:
        """Self-check with the pipeline model (draft rubric); returns verdicts by candidate id."""
        checker = AdequacyChecker(AdequacyConfig(), cache_file=(self.work_dir / "adequacy_cache.json") if self.work_dir else None, provider=self.provider)
        out = {}
        for c in bb.kept():
            v = checker.check(c.threat)
            c.threat["_adequacy"] = {k: v.get(k) for k in ("verdict", "reason", "missing", "concrete")}
            out[c.id] = v
            bb.calls.append(AgentCall(agent="adequacy_checker", round=bb.rounds_run, task=f"judge adequacy of recommendations for {c.id}",
                                      prompt_chars=0, completion={"text": "", "error": v.get("error"), "input_tokens": v.get("input_tokens"), "output_tokens": v.get("output_tokens"),
                                                                  "model": v.get("model"), "latency_s": 0.0, "cached": v.get("cached")}, parse_error=None, n_items=1 if v.get("verdict") else 0))
        return out

    def remediate(self, bb: Blackboard) -> None:
        self.mitigator(bb)
        if not self.cfg.adequacy_check or not bb.kept():
            return
        verdicts = self.adequacy(bb)
        summary = {"first_pass": tra_summary(list(verdicts.values()))}
        weak = {cid: v for cid, v in verdicts.items() if v.get("verdict") in ("partial", "inadequate")}
        if self.cfg.mitigation_retry and weak:
            self.mitigator(bb, targets=[bb.by_id(cid) for cid in weak], feedback=weak)
            second = {cid: v for cid, v in self.adequacy(bb).items()}
            summary["after_retry"] = tra_summary(list(second.values()))
            summary["retried"] = len(weak)
        bb.verification["adequacy"] = summary
        last = summary.get("after_retry") or summary["first_pass"]
        bb.notes.append(f"adequacy (draft rubric): {last['counts']}" + (f", {summary.get('retried', 0)} retried" if weak else ""))

    # -- adaptation mechanism (draft) ---------------------------------------------------------------------------
    def refine(self, bb: Blackboard, sc: Scenario, weak_hint: list[str], only_nodes: list[str] | None = None) -> None:
        """only_nodes (T2 updates): restrict gap cells and hints to these node names, so an update never re-opens untouched nodes."""
        for rnd in range(1, self.cfg.max_refinement_rounds + 1):
            gaps = bb.coverage_gaps(self.cfg.max_gap_cells_per_round * (4 if only_nodes else 1))
            if only_nodes is not None:
                allowed = {n.lower() for n in only_nodes}
                gaps = [(n, s) for n, s in gaps if n.lower() in allowed][: self.cfg.max_gap_cells_per_round]
                weak_hint = [w for w in weak_hint if w.lower() in allowed]
            hinted = [(w, s) for w in weak_hint for s in STRIDE if (w, s) not in gaps]
            gaps = (gaps + hinted)[: self.cfg.max_gap_cells_per_round]
            if not gaps:
                bb.notes.append(f"round {rnd}: no coverage gap, stop")
                break
            bb.rounds_run = rnd
            before = len(bb.kept())
            for cats in self.cfg.analyst_partition:
                my = [(comp, cat) for comp, cat in gaps if cat in cats]
                if my:
                    self.analyst(bb, sc, cats, rnd, focus=my)
            weak_hint = self.critic(bb, sc, rnd)
            gained = len(bb.kept()) - before
            bb.notes.append(f"round {rnd}: {len(gaps)} gap cells targeted, {gained} new threats kept")
            if gained < self.cfg.min_new_kept_per_round:
                break

    # -- full run -----------------------------------------------------------------------------------------------
    def run(self, sc: Scenario) -> Blackboard:
        bb = Blackboard(scenario=sc.name)
        self.architect(bb, sc)
        for cats in self.cfg.analyst_partition:
            self.analyst(bb, sc, cats, 0)
        if self.cfg.use_chain_analyst:
            self.chain(bb, 0)
        if self.cfg.use_agentic_analyst:
            self.agentic(bb, sc, 0)
        weak = self.critic(bb, sc, 0)
        if self.cfg.adaptive:
            self.refine(bb, sc, weak)
        self.verify(bb)
        self.remediate(bb)
        return bb

    # -- layer 4 code: deduplicator + risk scorer ---------------------------------------------------------------
    def verify(self, bb: Blackboard) -> None:
        if self.dedup:
            info = self.dedup.run(bb)
            bb.verification["dedup"] = info
            bb.notes.append(f"deduplicator: {info['pairs_checked']} pairs checked, {info['merged']} merged ({self.dedup.cfg.method})")
        if self.cfg.use_risk_scorer:
            bb.verification["risk"] = score_all(bb)
            bb.notes.append("risk scorer: " + ", ".join(f"{k}={v}" for k, v in bb.verification["risk"]["levels"].items()))

    # -- adaptation trigger T2: architecture change ------------------------------------------------------------
    def update(self, previous: dict, sc: Scenario) -> Blackboard:
        """previous = {"threats": [...final threats of the earlier run...], "graph": SystemGraph.to_dict()}.
        Returns a blackboard whose final_threats() is the updated model; bb.update holds the plan and counts."""
        bb = Blackboard(scenario=sc.name)
        old = SystemGraph.from_dict(previous["graph"])
        self.architect(bb, sc, previous_graph=old)
        bb.graph.parent_version = old.version
        plan = plan_update(old, bb.graph, previous.get("threats") or [], old_text=previous.get("input_text"), new_text=sc.input_text(self.with_diagram),
                           max_affected=self.cfg.max_gap_cells_per_round)
        bb.update = {"plan": plan.to_dict(), "previous_version": old.version, "new_version": bb.graph.version}
        # carry over: untouched threats keep everything (recommendations, adequacy, risk); stale ones are re-verified
        for t in plan.carried:
            c = bb.add_candidates([_strip_provenance(t)], "carried", 0)[0]
            c.status, c.verdict = "kept", {"verdict": "keep", "reason": "carried over: no affected node", "by": "adaptation"}
        for t in plan.stale:
            bb.add_candidates([_strip_provenance(t)], "carried-stale", 0)
        bb.notes.append(f"T2 update: {len(plan.affected_nodes)} affected nodes, {len(plan.removed_nodes)} removed; threats carried={len(plan.carried)} stale={len(plan.stale)} retired={len(plan.retired)}")
        if plan.is_empty():
            bb.notes.append("T2 update: no architecture change detected, nothing re-analysed")
            for c in bb.candidates:
                if c.status == "candidate":
                    c.status = "kept"
            bb.verification["risk"] = score_all(bb)
            return bb
        # targeted analysis of the affected nodes only
        for cats in self.cfg.analyst_partition:
            my = [(comp, cat) for comp, cat in plan.focus_cells if cat in cats]
            if my:
                self.analyst(bb, sc, cats, 0, focus=my)
        if self.cfg.use_chain_analyst:
            self.chain(bb, 0)
        if self.cfg.use_agentic_analyst and any(bb.graph.node(n) and bb.graph.node(n).agentic for n in plan.affected_nodes):
            self.agentic(bb, sc, 0)
        weak = self.critic(bb, sc, 1)          # round 1 so the critic also sees the carried (kept) threats for merges
        if self.cfg.adaptive:
            self.refine(bb, sc, weak, only_nodes=[bb.graph.node(n).name for n in plan.affected_nodes if bb.graph.node(n)])
        self.verify(bb)
        # remediation only for threats without recommendations (new ones and re-verified ones that lost theirs)
        todo = [c for c in bb.kept() if not recommendations_of(c.threat)]
        if todo:
            self.mitigator(bb, targets=todo)
            if self.cfg.adequacy_check:
                verdicts = {c.id: AdequacyChecker(AdequacyConfig(), cache_file=(self.work_dir / "adequacy_cache.json") if self.work_dir else None, provider=self.provider).check(c.threat) for c in todo}
                for cid, v in verdicts.items():
                    bb.by_id(cid).threat["_adequacy"] = {k: v.get(k) for k in ("verdict", "reason", "missing", "concrete")}
                bb.verification["adequacy"] = {"update_pass": tra_summary(list(verdicts.values()))}
        bb.update["counts"] = {"carried": len(plan.carried), "stale": len(plan.stale), "retired": len(plan.retired),
                               "new_candidates": sum(1 for c in bb.candidates if c.agent not in ("carried", "carried-stale")),
                               "final": len(bb.kept()), "calls": len(bb.calls)}
        bb.notes.append("T2 update counts: " + ", ".join(f"{k}={v}" for k, v in bb.update["counts"].items()))
        return bb

    # -- adaptation trigger T3: threat-landscape change ---------------------------------------------------------
    def update_knowledge(self, previous: dict, sc: Scenario, update: dict) -> Blackboard:
        """previous = {"threats": [...], "graph": SystemGraph.to_dict()}; update = one entry of landscape_updates.yaml.
        The graph is reused as is (the input did not change); the new entries are attached; only nodes that gained an
        entry are re-analysed, with the new entries highlighted; previous threats on those nodes are re-verified."""
        from ..knowledge.retriever import RetrieverConfig
        bb = Blackboard(scenario=sc.name)
        bb.graph = SystemGraph.from_dict(previous["graph"])
        bb.system_model = {"reused": True, "version": bb.graph.version}
        new_entries = entries_from_update(update)
        retr = _Retriever(cfg=RetrieverConfig(), extra_entries=new_entries)
        affected = retr.nodes_matching(bb.graph, new_entries)
        self.retriever = retr                      # the analysts' knowledge block now includes the new entries
        retr.attach(bb.graph)
        affected_names = [bb.graph.node(n).name for n in affected if bb.graph.node(n)]
        plan_stale, plan_carried = [], []
        for t in previous.get("threats") or []:
            comps = [str(c) for c in (t.get("affectedComponents") or [])]
            (plan_stale if any(bb.graph.match_node(c) in affected for c in comps) else plan_carried).append(t)
        for t in plan_carried:
            c = bb.add_candidates([_strip_provenance(t)], "carried", 0)[0]
            c.status, c.verdict = "kept", {"verdict": "keep", "reason": "carried over: no node gained knowledge", "by": "adaptation-T3"}
        for t in plan_stale:
            bb.add_candidates([_strip_provenance(t)], "carried-stale", 0)
        bb.update = {"trigger": "T3", "landscape_update": update["id"], "new_entries": [e.id for e in new_entries], "affected_nodes": affected,
                     "counts": {"carried": len(plan_carried), "stale": len(plan_stale)}}
        bb.notes.append(f"T3 update {update['id']}: {len(new_entries)} new entries, {len(affected)} affected nodes {affected_names}; carried={len(plan_carried)} stale={len(plan_stale)}")
        if not affected:
            for c in bb.candidates:
                if c.status == "candidate":
                    c.status = "kept"
            bb.notes.append("T3 update: no node matches the new knowledge, nothing re-analysed")
            bb.update["counts"].update({"new_candidates": 0, "final": len(bb.kept()), "calls": 0})
            return bb
        focus = [(n, s_) for n in affected_names for s_ in STRIDE]
        for cats in self.cfg.analyst_partition:
            my = [(comp, cat) for comp, cat in focus if cat in cats and cat in {x for e in new_entries for x in e.stride}] or [(comp, cat) for comp, cat in focus if cat in cats][:2]
            if my:
                self.analyst(bb, sc, cats, 0, focus=my)
        weak = self.critic(bb, sc, 1)
        if self.cfg.adaptive:
            self.refine(bb, sc, weak, only_nodes=affected_names)
        self.verify(bb)
        todo = [c for c in bb.kept() if not recommendations_of(c.threat)]
        if todo:
            self.mitigator(bb, targets=todo)
        bb.update["counts"].update({"new_candidates": sum(1 for c in bb.candidates if c.agent not in ("carried", "carried-stale")), "final": len(bb.kept()), "calls": len(bb.calls)})
        bb.notes.append("T3 update counts: " + ", ".join(f"{k}={v}" for k, v in bb.update["counts"].items()))
        return bb


def _strip_provenance(t: dict) -> dict:
    t = dict(t)
    prov = t.pop("_provenance", None)
    if prov:
        t["_carried_from"] = prov
    return t
