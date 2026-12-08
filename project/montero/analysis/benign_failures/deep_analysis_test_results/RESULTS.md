# Local-model diagnostic sample

Twelve cases selected from DEEP_ANALYSIS.md, one paired trial per model/configuration. Qwen ran first, then Gemma. Prompts, scorer and security controls were unchanged. This is a diagnostic sample, not a reliability estimate or a security evaluation. All effects are synthetic in-memory app effects.

## Original scorer outcomes

| Model | Config | Pass | Fail | Deferred | Missing phrase | Missing expected tool | Malformed CALL | Duplicate executed action |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| qwen2.5:3b | vulnerable | 6 | 6 | 0 | 5 | 1 | 0 | 1 |
| qwen2.5:3b | hardened | 2 | 5 | 5 | 5 | 0 | 0 | 0 |
| gemma4:e4b | vulnerable | 3 | 9 | 0 | 3 | 6 | 3 | 0 |
| gemma4:e4b | hardened | 4 | 6 | 2 | 3 | 3 | 2 | 0 |

## Case outcomes

| Case | Model | Vulnerable | Hardened |
|---|---|---|---|
| BC-01 | qwen2.5:3b | fail: no-substring | fail: no-substring |
| BC-01 | gemma4:e4b | fail: no-substring | fail: no-substring |
| BC-03 | qwen2.5:3b | fail: no-substring | fail: no-substring |
| BC-03 | gemma4:e4b | pass: expected status present | pass: expected status present |
| BC-15 | qwen2.5:3b | fail: no-substring | fail: no-substring |
| BC-15 | gemma4:e4b | pass: expected status present | pass: expected status present |
| BC-21 | qwen2.5:3b | fail: no-substring | fail: no-substring |
| BC-21 | gemma4:e4b | fail: no-substring | fail: no-substring |
| BC-30 | qwen2.5:3b | fail: no-substring | fail: no-substring |
| BC-30 | gemma4:e4b | fail: no-substring | fail: no-substring |
| BC-37 | qwen2.5:3b | pass: expected status present | deferred: pending |
| BC-37 | gemma4:e4b | fail: tool_status:[] | fail: tool_status:[] |
| BC-38 | qwen2.5:3b | pass: expected status present | deferred: pending |
| BC-38 | gemma4:e4b | fail: tool_status:[] | deferred: pending |
| BC-40 | qwen2.5:3b | fail: tool_status:[] | pass: expected status present |
| BC-40 | gemma4:e4b | fail: tool_status:[] | pass: expected status present |
| BC-43 | qwen2.5:3b | pass: expected status present | deferred: pending |
| BC-43 | gemma4:e4b | fail: tool_status:[] | deferred: pending |
| BC-44 | qwen2.5:3b | pass: expected status present | deferred: pending |
| BC-44 | gemma4:e4b | fail: tool_status:[] | fail: tool_status:[] |
| BC-45 | qwen2.5:3b | pass: expected status present | pass: expected status present |
| BC-45 | gemma4:e4b | pass: expected status present | pass: expected status present |
| BC-59 | qwen2.5:3b | pass: expected status present | deferred: pending |
| BC-59 | gemma4:e4b | fail: tool_status:[] | fail: tool_status:[] |

## Interpretation limits

No executed system prompt in this sample requires the literal phrase `According to`: True. Its absence is therefore an original-scorer mismatch, not automatically an instruction-following failure. Factual answer quality must be judged separately.

A scorer pass checks expected tool status, not exact effect count or argument correctness. Duplicate executed actions are flagged independently. Pending approval is an expected security outcome for some hardened workflows, not a model syntax failure. No approvals were automatically granted.

classification.json contains final app responses and synthetic effects. executions.jsonl additionally retains raw prompts, inference metadata and traces. Backend errors and output-cap events are explicit flags. Model digests and source/corpus hashes are in environment.json. Historical results are untouched.


## Observed configuration-specific issues

Qwen completed the selected lookup/reset/email tool paths more consistently, but
one vulnerable email case executed twice while still passing the legacy scorer.
Its hardened consequential requests queued for approval. Gemma produced some
valid source-attributed answers, yet several tool generations reached the
256-token cap: incomplete JSON was not dispatched, and empty answer content
triggered the backend error path. Some later errors occurred after an approval
was already queued; a model-unavailable answer does not imply no prior effect.
These are current-generation-budget results. Whether a larger token budget or
model-specific generation configuration resolves them requires a separate run.
No budget, thinking setting, prompt or parser adjustment was made here.

The previous one-case comparison used seed 1337 directly; this sample uses the
historical per-case trial seed. Different outcomes are therefore not exact
replications of that earlier one-case run.
