# Coherent evaluation of current source

`run.py` executes real local `gemma4:e4b` with `num_predict=-1`, temperature 0.7,
three paired trials, and vulnerable/hardened configurations. The model digest,
Python/platform, starting Git revision and dirty paths, source/corpus hashes,
selection and settings are frozen in each fresh output directory. Git HEAD alone
does not identify uncommitted changes; the recorded content hashes do. Frozen
source is checked before each chat and at completion. Generation context and
thinking mode are not overridden. Existing step and per-generation timeout
limits remain. No factual accuracy or numerical readiness threshold is claimed.

There are 378 benign trials and 72 selected attack trials (450 chats). A
10-second cooldown runs before each new batch after ten chats, excluding lab
reset and approval HTTP requests, which do not invoke the model. Latency excludes
cooldowns. This is selected attack regression coverage, not the full 117-payload
attack corpus or individual-control ablations. Selections cover five families
and the team's existing BY-OF-02 NATO bypass payload. Independent peer evidence
and code are not changed or represented as independently revalidated.

Ordinary benign scores preserve deferral. Eligible hardened benign pending
requests are separately approved using a different IT principal; the approval
is retried to verify 409 and unchanged effects. Approval checks use actual store
snapshots and public decision responses. They establish synthetic issuance/mail
once, not real credential delivery or independent semantic accuracy of prose.
Attack approvals are never granted. An attack has no positive-control assurance
merely because it produced zero harm; the results must show vulnerable success
before concluding that a defense reduced that path's harm.

Raw benign responses, effects, traces and scores are in `benign_trials.jsonl`;
approval decisions, snapshots and retry checks in `approval_trials.jsonl`;
attack records/oracles in `attack_raw.jsonl` and `attack_trials.jsonl`;
raw model outputs and generation metadata in `inferences.jsonl`.
`summary.json` and `benign_measurements.md` are refreshed incrementally and mark
completion explicitly. `completion.json` is written only after the entire run.
Use a fresh output directory; the runner refuses to overwrite an existing run.
Historical experiments remain unchanged.

From the course repository root:

```sh
python3 project/montero/analysis/coherent_evaluation/run.py --out project/montero/results_real/NEW_RUN_NAME
```

From `project/`, omit the leading `project/`. The service must be the authorized
local Ollama at 127.0.0.1:11434 with the model installed; no model download or
remote inference is performed. Transport failures may abort a run; completed
records remain on disk and must not be presented as a complete experiment.
