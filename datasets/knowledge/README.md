# Knowledge layer sources (architecture v1, layer 2)

| File | Content | Origin | License |
|---|---|---|---|
| `cwe.json` | all CWE entries of the Research Concepts view: id, name, short description, abstraction, parents | MITRE CWE CSV, built by `build_knowledge.py` | CWE Terms of Use |
| `capec.json` | all CAPEC attack patterns with their related CWE ids | MITRE CAPEC CSV | CAPEC Terms of Use |
| `attack.json` | all ATT&CK Enterprise techniques with tactics and platforms; `cloud: true` when a cloud platform applies | MITRE ATT&CK STIX bundle | Apache-2.0 |
| `aws_misconfiguration_catalog.yaml` | curated AWS misconfiguration patterns with keywords, STRIDE, CWE and ATT&CK hints, each citing an AWS documentation page | research team, draft v1 | project |
| `agent_attack_taxonomy.yaml` | curated taxonomy of attacks on LLM-agent components, citing the literature review's references | research team, draft v1 | project |
| `manifest.json` | versions, fetch dates and hashes of the sources | `build_knowledge.py` | |

Rebuild: `datasets/knowledge/fetch_knowledge.sh` (downloads to `datasets/raw/knowledge/`, git-ignored, then builds). The compact JSON files are committed so that every run is reproducible against a recorded manifest; re-fetching produces a new manifest and must be committed as a new version.

The two curated files are drafts: entries were written from public documentation, not copied from a dataset, and their CWE / ATT&CK references are hints for the analysts. The researcher may edit them; bump `version` in the file header when doing so.
