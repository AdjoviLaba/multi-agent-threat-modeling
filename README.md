# Multi-Agent LLM-Based Automated and Adaptive Threat Modeling

Code for the paper *Multi-Agent LLM-Based Automated and Adaptive Threat Modeling for Complex Software Systems*: a multi-agent framework that turns AWS CDK code into a typed system graph and generates, verifies and mitigates STRIDE threats, the seven baselines it is compared with, and the evaluation pipeline (LLM judge, metrics) used on ten ACSE-Eval architectures.

## Layout

| Path | Content |
|---|---|
| `src/tmexp/` | the framework (`agents/`), baselines (`baselines/`), knowledge retrieval (`knowledge/`), pipeline defences (`defence/`), LLM judge (`judge.py`) and scoring (`scoring.py`) |
| `prompts/` | all prompts, one versioned file each (agents, baselines, matcher) |
| `experiments/pilot-acse-eval/` | run scripts, configs and scoring scripts of the pilot |
| `experiments/adversarial/` | attack variants and runner for the pipeline robustness axis (implemented, not evaluated in the paper) |
| `datasets/` | threat knowledge catalogs (CWE, CAPEC, ATT&CK, AWS misconfiguration patterns), architecture-change variants and attack inputs; ACSE-Eval itself is fetched, not stored |
| `results/` | the eight final runs of the paper (see below) |
| `tests/` | unit tests, no API calls |

## Install

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"            # add ".[stride-gpt]" for the STRIDE-GPT baseline
cp .env.example .env               # fill in the providers you use
python -m pytest -q                # needs ACSE-Eval (next step) for one test
```

## Data

ACSE-Eval (CC BY-SA 4.0, snapshot of 2025-09-10) is not redistributed here:

```bash
python -c "from huggingface_hub import snapshot_download as s; s(repo_id='ACSE-Eval/ACSE-Eval', repo_type='dataset', local_dir='datasets/raw/acse-eval')"
```

## Run

The pilot configuration is `experiments/pilot-acse-eval/config.azure-gpt-6-sol.yaml` (10 scenarios drawn with `random.Random(42)`, every condition on the same model).

```bash
python experiments/pilot-acse-eval/run_single_prompt.py --provider mock-oracle      # dry run, must give P = R = F1 = 1
python experiments/pilot-acse-eval/run_single_prompt.py --config experiments/pilot-acse-eval/config.azure-gpt-6-sol.yaml
python experiments/pilot-acse-eval/run_multi_agent.py   --config experiments/pilot-acse-eval/config.azure-gpt-6-sol.yaml   # add --no-adaptive for the ablation
experiments/pilot-acse-eval/run_all_gpt6sol.sh 200      # all conditions with a spend guard (USD limit as argument)
```

Other runners: `run_stride_gpt.py`, `run_advanced_prompting.py` (`--technique chain_of_thought | few_shot | self_consistency`), `run_react.py`. Each run writes `results/<date>_<experiment>_<id>/` with `config.yaml`, `raw/` and `metrics.json`.

Threat-level scoring with the LLM judge (every reference-generated pair, one process per run folder):

```bash
python experiments/pilot-acse-eval/rescore_judge.py --all-pairs --judge-provider azure-openai --judge-model Kimi-K2.6 \
  --judge-version judge-v1-draft-kimi-k2.6 --judge-max-tokens 8000 results/<run>
```

Judge calibration against a model adjudicator: `adjudicate_pairs.py` and `evaluate_matcher.py`.

## Results

`results/` holds the eight runs reported in the paper (STRIDE-GPT, single prompt, chain of thought, few-shot, self-consistency, ReAct, and the multi-agent framework with and without refinement). Each folder contains the run configuration with prompt hashes, the raw model outputs (`raw/`), the ACSE-Eval set-level metrics (`metrics.json`), the threat-level metrics (`metrics.judge-rule-v1-draft-allpairs.json`) and every judged pair with its verdict and reason (`analysis/judge_pairs.csv`).

## Notes on reproducibility

- gpt-6-sol rejects `temperature` and `seed`; runs use the model's default sampling and cannot be reproduced call by call. The provider records the dropped parameters in every completion.
- Each prompt file's hash (SHA-256 of the whole file, header comment included) is stored in the run configuration. The prompt files here are byte-identical to the ones used, so the header comments keep references to design notes that are not part of this repository.
- Provider keys are read from the environment (`.env`, git-ignored). Nothing in this repository contains credentials.

## License

MIT, see `LICENSE`. ACSE-Eval (CC BY-SA 4.0) and the MITRE CWE, CAPEC and ATT&CK data in `datasets/knowledge/` keep their own licenses.
