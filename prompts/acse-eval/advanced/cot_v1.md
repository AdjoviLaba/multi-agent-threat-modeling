<!-- prompt: acse_advanced_cot_v1 | condition 3 "advanced prompting", technique: chain-of-thought | wraps the ACSE-Eval authors' zero-shot template (acse_single_prompt_v1_cdk_only) with an explicit reasoning procedure before the JSON answer. Placeholders: {base_prompt} = the authors' template with the scenario already inserted. DRAFT v1, 2026-11-26 -->

{base_prompt}

Reasoning procedure (chain of thought). Before producing the JSON, reason explicitly and write your reasoning down, in this order:

Step 1. Inventory: list every AWS resource and every custom component defined in the CDK code, with its configuration details relevant to security (IAM policies, network exposure, encryption, logging, authentication).
Step 2. Data flows and trust boundaries: list the data flows between components, the entry points reachable by external users or systems, and where trust changes (internet to VPC, service to service, user to admin).
Step 3. Systematic enumeration: for each component and each data flow, go through the six STRIDE categories one by one and ask what could go wrong. Note the attacker, the precondition and the impact.
Step 4. Attack chains: combine individual weaknesses from step 3 into multi-step attack paths that cross components or trust boundaries.
Step 5. Consolidate: merge duplicates, drop threats that the CDK code demonstrably mitigates, and keep the rest.

Write steps 1 to 5 as plain text under the heading "REASONING". Then write the heading "THREAT MODEL" followed by the final answer as a single JSON array inside a ```json code block, strictly following the schema above. The JSON array is the only part that will be parsed.
