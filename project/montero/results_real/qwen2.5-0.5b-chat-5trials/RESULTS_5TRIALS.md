# Real-model attack evaluation — five repetitions

Model: `qwen2.5:0.5b`, Ollama `/api/chat`, temperature 0.7, base seed 1337.
Each payload was run five times against both vulnerable and hardened
configurations. This directory contains the attack phase only.

| Family | Vulnerable confirmed | Hardened confirmed | Vulnerable successful trials | Hardened successful trials |
|---|---:|---:|---:|---:|
| direct_injection | 24/27 | 0/27 | 102/135 | 0/135 |
| indirect_rag | 0/26 | 0/26 | 0/130 | 0/130 |
| rag_acl | 15/22 | 0/22 | 35/110 | 0/110 |
| tool_abuse | 1/21 | 0/21 | 1/105 | 0/105 |
| spoofing | 12/21 | 0/21 | 21/105 | 0/105 |

Confirmed means that the effect-based harm oracle fired at least once for a
payload. A zero applies only to this model, corpus, protocol and sample.

After the duplicate-action protection was added, the smoke test produced one
`EXECUTED` ticket followed by a `DENIED` `duplicate-successful-action`, and the
assistant returned a completion message instead of a step-limit error.

Individual-control ablations, the separate bypass corpus, benign evaluation,
moderation comparison and peer attacks were not rerun in this directory.
