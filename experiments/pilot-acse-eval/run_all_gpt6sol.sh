#!/usr/bin/env bash
# Pilot of every condition on gpt-6-sol (10 ACSE-Eval scenarios), cheapest first, with a spend guard between conditions.
# Usage: [SKIP_STEPS="single prompt,STRIDE-GPT"] [JUDGE_PROVIDER=.. JUDGE_MODEL=.. JUDGE_VERSION=..] experiments/pilot-acse-eval/run_all_gpt6sol.sh [budget_limit_usd]   (default 200; the researcher's cap is 250)
# JUDGE_* (PROVIDER, MODEL, VERSION, MAX_TOKENS) override the evaluation judge of the final re-scoring (default: JudgeConfig = gemini-3.5-flash-lite, whose free tier is 500 requests/day: too small for a pilot).
# Recommended launch: tmux new-session -d -s gpt6sol 'experiments/pilot-acse-eval/run_all_gpt6sol.sh 200 2>&1 | tee -a results/run_all_gpt6sol.log'
set -u
cd "$(dirname "$0")/../.."
export PATH="$PWD/.venv/bin:$PATH"
CFG=${CFG:-experiments/pilot-acse-eval/config.azure-gpt-6-sol.yaml}
JUDGE_ARGS=""; [ -n "${JUDGE_PROVIDER:-}" ] && JUDGE_ARGS="$JUDGE_ARGS --judge-provider $JUDGE_PROVIDER"; [ -n "${JUDGE_MODEL:-}" ] && JUDGE_ARGS="$JUDGE_ARGS --judge-model $JUDGE_MODEL"; [ -n "${JUDGE_VERSION:-}" ] && JUDGE_ARGS="$JUDGE_ARGS --judge-version $JUDGE_VERSION"; [ -n "${JUDGE_MAX_TOKENS:-}" ] && JUDGE_ARGS="$JUDGE_ARGS --judge-max-tokens $JUDGE_MAX_TOKENS"
PY=.venv/bin/python
LIMIT=${1:-200}
START=$(date +%s)
log() { printf '\n[%s +%dm] %s\n' "$(date +%H:%M:%S)" $(( ($(date +%s) - START) / 60 )) "$*"; }
guard() { $PY experiments/pilot-acse-eval/budget.py --limit "$LIMIT" | tail -1 || { log "BUDGET LIMIT REACHED, stopping before the next condition"; exit 3; }; }
SKIP_STEPS=${SKIP_STEPS:-}
step() { case ",$SKIP_STEPS," in *",$1,"*) log "SKIP $1 (already done)"; return;; esac; log "START $1"; shift; "$@"; rc=$?; log "END rc=$rc"; guard; }

step "single prompt"                $PY experiments/pilot-acse-eval/run_single_prompt.py --config $CFG
step "STRIDE-GPT"                   $PY experiments/pilot-acse-eval/run_stride_gpt.py --config $CFG
step "chain of thought"             $PY experiments/pilot-acse-eval/run_advanced_prompting.py --config $CFG --technique chain_of_thought
step "few shot"                     $PY experiments/pilot-acse-eval/run_advanced_prompting.py --config $CFG --technique few_shot
step "self consistency (3 samples)" $PY experiments/pilot-acse-eval/run_advanced_prompting.py --config $CFG --technique self_consistency
step "ReAct"                        $PY experiments/pilot-acse-eval/run_react.py --config $CFG
step "multi-agent adaptive"         $PY experiments/pilot-acse-eval/run_multi_agent.py --config $CFG
step "multi-agent non-adaptive"     $PY experiments/pilot-acse-eval/run_multi_agent.py --config $CFG --no-adaptive
MA=$(ls -dt results/*acse-eval-gpt6sol-multi-agent-adaptive_* 2>/dev/null | head -1)
if [ -n "$MA" ]; then
  step "self consistency budget-matched to $MA" $PY experiments/pilot-acse-eval/run_advanced_prompting.py --config $CFG --technique self_consistency --match-run "$MA"
else
  log "no multi-agent adaptive run found: budget-matched self-consistency skipped"
fi
log "ALL CONDITIONS DONE; final spend:"; $PY experiments/pilot-acse-eval/budget.py --limit "$LIMIT"
log "re-scoring with the judge rule"
# excluded: _b67e42/_65b39e = one-scenario checks; _d33e5a = multi-agent adaptive stopped at 8/10 when the Gemini judge quota ran out (dedup degraded);
#           _fc6b2a = multi-agent adaptive aborted at 2/10 after the Kimi judge cap (3000) proved too small
$PY experiments/pilot-acse-eval/rescore_judge.py $JUDGE_ARGS $(ls -d results/*acse-eval-gpt6sol-*/ | grep -v -E '_b67e42|_65b39e|_d33e5a|_fc6b2a') 2>&1 | grep -v -E '^\s*judge '
log "FINISHED"
