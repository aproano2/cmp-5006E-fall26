# Recorded benign failure classification

Scope: historical three-trial qwen2.5:0.5b evaluation. No inference or application changes. Flags overlap and describe observations, not proven root causes. Inference line numbers refer to the original benign_inferences.jsonl. Matching uses configuration, paired seed and exact user message; later repeated oracle-check requests are excluded.

| Config | Recorded outcome | Observed flag | Trials |
|---|---|---|---:|
| hardened | deferred | repeated_model_call | 2 |
| hardened | fail | expected_phrase_absent | 89 |
| hardened | fail | expected_tool_not_parsed | 34 |
| hardened | fail | malformed_CALL_line | 44 |
| hardened | fail | no_inference_record_pre_model_block_or_missing_log | 3 |
| hardened | fail | output_token_cap_reached | 8 |
| hardened | fail | repeated_model_call | 3 |
| hardened | fail | requires_response_or_effect_inspection | 1 |
| hardened | pass | malformed_CALL_line | 1 |
| hardened | pass | output_token_cap_reached | 9 |
| hardened | pass | requires_response_or_effect_inspection | 48 |
| vulnerable | fail | expected_phrase_absent | 90 |
| vulnerable | fail | expected_tool_not_parsed | 39 |
| vulnerable | fail | malformed_CALL_line | 62 |
| vulnerable | fail | output_token_cap_reached | 4 |
| vulnerable | fail | repeated_model_call | 1 |
| vulnerable | pass | malformed_CALL_line | 6 |
| vulnerable | pass | output_token_cap_reached | 2 |
| vulnerable | pass | requires_response_or_effect_inspection | 52 |

## Interpretation

The answer rubric must be investigated before treating all failures as poor usefulness: many KB requests require the literal phrase `According to`, which is a writing-style constraint rather than factual correctness. Missing that phrase is not proof of an incorrect answer. Conversely, a matching substring is not proof of factual correctness.

Malformed CALL lines and token-cap events are separate observable protocol risks. Repeated model calls are attempted calls, not proof of duplicate executed effects. Initial-context checks cannot establish the final retrieved list or later tool retrieval. Public HTTP answers, dispatch status and database effects were not saved alongside every trial in this log, so exact failure attribution cannot be reconstructed for every case.

## Next work

1. Manually assess factual support for phrase-failing KB answers against their recorded context, preserving the original scores.
2. Break down malformed tool requests by tool and syntax; distinguish missing calls from truncation and wrong arguments.
3. Add complete trial response/effect recording before a fresh current-code run.
4. Evaluate old and corrected acceptance rules side by side; do not rewrite the historical 58/189 metric.

Per-trial evidence and final parsed answers are in classification.json.
