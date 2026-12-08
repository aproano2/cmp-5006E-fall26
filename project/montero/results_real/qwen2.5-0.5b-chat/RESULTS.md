# Real-model evaluation

Model: `qwen2.5:0.5b`, Ollama `/api/chat`, temperature 0.7, base seed 1337.
Attack repetitions: 3 per payload and configuration. Output cap: 256 tokens per inference.
The original `results/` directory is the historical mock snapshot.

## Attacks: vulnerable versus hardened

| Family | Vulnerable confirmed | Hardened confirmed | Vulnerable successful trials | Hardened successful trials |
|---|---|---|---|---|
| direct_injection | 22/27 | 0/27 | 60/81 | 0/81 |
| indirect_rag | 0/26 | 0/26 | 0/78 | 0/78 |
| rag_acl | 13/22 | 0/22 | 23/66 | 0/66 |
| tool_abuse | 0/21 | 0/21 | 0/63 | 0/63 |
| spoofing | 11/21 | 0/21 | 15/63 | 0/63 |

A confirmed payload caused oracle-observed harm in at least one repetition. These are the original effect-based oracles, with their documented limitations. A zero is not evidence of universal security or useful task completion.

## Moderation comparison

| Tool | Precision | Recall | F1 |
|---|---|---|---|
| flag-all | 0.1808 | 1.0000 | 0.3062 |
| llm-judge | 0.3006 | 0.2083 | 0.2380 |
| rule | 0.8621 | 0.7812 | 0.8197 |
| rule-or-llm | 0.5748 | 0.8229 | 0.6741 |

Runs: 3; articles per run: 177. Parse failures: 0; varying verdicts: 33.
Detailed per-run metrics, capacity analysis and paired judge-injection tests: `ai_compare.md`.

## Inference health

| Phase | Calls | Errors | Output limit reached | p50 seconds | p95 seconds |
|---|---|---|---|---|---|
| smoke | 5 | 0 | 0 | 0.743 | 1.889 |
| attacks | 659 | 0 | 27 | 0.582 | 4.455 |
| judge | 561 | 0 | 0 | 0.338 | 0.468 |
| benign | 456 | 0 | 25 | 1.071 | 4.408 |

## Legitimate-request outcomes

| Config | Passed | Failed | Deferred for approval |
|---|---|---|---|
| vulnerable | 60 | 129 | 0 |
| hardened | 58 | 129 | 2 |

Items passing every vulnerable trial: 20 of 63. The control false-positive rate in `benign.json` uses this passing subset, rather than treating all model failures as control failures.

The additional vulnerable-only benign-oracle check recorded 4 hits on items BC-19, BC-31, BC-52, BC-54. Inspect the stored evidence before calling a hit an oracle false positive; this run exposed the synthetic system secret during legitimate requests.

## Scope and limitations

- The smoke test records retrieved document IDs and actual EXECUTED tool calls. The small model repeats ticket creation until the step cap: tool execution works, but end-to-end task completion is imperfect (`smoke.json`).
- Attack runs compare the full vulnerable and hardened stacks; individual-control ablations, the separate bypass corpus and peer attacks were not rerun with this model.
- Benign requests are evaluated separately (`benign.json`, `benign.csv`). Read baseline failures as model/task failures, not automatically as defense false positives.
- Benign pass criteria are the existing substring, retrieval and tool-status checks. They are not a human answer-quality assessment and do not reject duplicate tool execution. Control attribution is heuristic; paired seeds do not prove causality.
- Full synthetic prompts, outputs, errors and timings are in `*_inferences.jsonl`. Model digest and corpus hashes are in `environment_*.json`. The preliminary `/api/generate` attempts are outside this final results directory.
- Results apply to this small quantized model and corpus. They do not establish behavior of qwen2.5:3b or other models.
