# Benign measurement reporting

The benign harness now writes `benign_measurements.md`, richer `benign.json` and
per-trial CSV/JSONL alongside the existing conditional control cost. It does not
run additional inference or grant human approvals to produce these metrics.

## Denominators

- Conditional FP: items that pass every vulnerable trial form the eligible set.
  Numerator: eligible items with at least one control-attributed failure.
  Both counts and the rate are reported. A missing baseline or an empty eligible
  set yields an unmeasured rate, not zero percent. The `fp_rate` compatibility
  field now follows that rule and may be null.
- Unconditional usefulness: pass/fail/deferred counts and rates use every trial,
  including every baseline-failing item. Pass is an observable acceptance proxy,
  not an externally reviewed factual-accuracy score.
- Baseline cohort: all baseline-failing item IDs and their outcomes under each
  configuration are retained. Without a vulnerable run, cohort identity remains
  unmeasured; it is not inferred from hardened failures.

The historical Qwen experiment has 20/63 items eligible for conditional FP and
43/63 baseline-failing items. Its vulnerable outcomes are 60 pass / 129 fail / 0
deferred; hardened outcomes are 58 pass / 129 fail / 2 deferred. Each total is
189. `historical_snapshot.json` recomputes those counts from retained CSV and
metadata, without rescoring or altering historical files. Cause/latency/effect
metrics not retained in that legacy CSV remain null.

## Independent diagnostics

Failure counts use exact scorer details. Deferral details retain errors after
queuing. Backend-error counts also inspect audit events, so an error cannot be
hidden merely because a particular scorer returned pass or deferred. These
secondary counts can overlap outcomes and must not be added to the fail total.

Duplicate effects are repeated identical store rows within one request, excluding
IDs/timestamps, using before/after evidence. The report gives measured-trial
coverage, trials with duplicates and extra-effect count. Distinct unintended
actions are separate acceptance failures, not necessarily duplicates. Missing
effect evidence is unmeasured, not zero. Pending approval rows are not executed
effects; queue duplication remains a separate acceptance failure reason.

Latency is measured around each HTTP chat request with a monotonic clock. It
includes server and inference work, including failed requests that return, but
excludes lab reset, evidence collection, the separate oracle checks and CPU
cooldowns. Nearest-rank p50/p95/max and measured-trial coverage are reported.
Transport exceptions that abort the current harness run remain a run-level
limitation, not a zero-latency response. Model inference latency and whole-batch
runtime are different metrics and are not conflated with request latency.

The existing approval deferral is not completed delivery. Full approval completion
must be exercised and scored separately. No acceptance threshold or factual
accuracy claim is introduced by this reporting change.

## Checks

`test_benign_reporting.py` verifies retention of all 189 trials when 43 items are
outside the eligible baseline, deferred/backend overlap, missing measurements,
and duplicate effects counted independently of the primary verdict.

Validation: 193 tests passed in the full suite; all four focused reporting tests
passed again after the final missing-baseline display adjustment.
`git diff --check` passed. No new Ollama inference was run.
