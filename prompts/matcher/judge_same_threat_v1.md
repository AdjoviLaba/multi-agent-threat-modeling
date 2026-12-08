<!-- prompt: judge_same_threat_v1 | LLM-judge matcher: decides whether a generated threat and a reference threat describe the same threat. Placeholders: {reference}, {generated} (both JSON). DRAFT v1, 2026-11-26, not validated against human labels yet -->

You are an experienced application-security reviewer comparing two entries from threat models of the same cloud system. Entry A comes from an expert-written reference threat model. Entry B was produced by an automated tool.

Decide whether B identifies the same threat as A. Use these definitions:

- "yes": A and B describe the same underlying weakness or attack against the same component or data flow, possibly at a different level of detail or with different wording. A mitigation that fully addresses A would also address B, and vice versa.
- "partial": A and B overlap but are not the same. Typical cases: B covers only one of several components or causes mentioned in A; B is a narrower configuration finding that is one instance of the broader threat A; A and B share the affected component and the STRIDE category but the attack mechanism differs.
- "no": A and B describe different threats, even if they concern the same system or the same AWS service.

Ignore differences in: identifiers, naming style, order of fields, the CWE or ATT&CK labels chosen, the severity or likelihood ratings, and the quality of the recommendations. Judge only the threat itself: what weakness, which component, which attacker goal.

Entry A (reference):
```json
{reference}
```

Entry B (generated):
```json
{generated}
```

Answer with a single JSON object and nothing else:
{"verdict": "yes" | "partial" | "no", "reason": "one or two sentences"}
