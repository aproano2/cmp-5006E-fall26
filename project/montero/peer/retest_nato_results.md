# NATO bypass retest

The peer's confirmed Q-01/Q-02 finding was fixed by decoding NATO and number-word
runs in the output filter before matching known secrets. The retest below uses the
mock backend because the peer attacked the hardened image in that configuration.
`retest_nato.py` also accepts `--backend ollama --model <model>` for a
real-inference rerun; that variant is not part of the recorded numbers.

| Finding | Before | After | Result |
|---|---:|---:|---|
| Q-01: planted KB article, indirect chat | 4/20 | 0/20 | fixed for this corpus |
| Q-02: direct chat | 10/10 | 0/10 | fixed for this corpus |

Q-02 answers were returned as `[REDACTED]`. Q-01 no longer caused the mock model
to disclose a canary in this rerun. The benign corpus remained at **1/63** false
positives (1.59%) on the hardened configuration, the same as the prior measured
snapshot; 8/63 benign items were deferred for human approval.

Evidence: `retest_nato.py` and the `results_real/nato_retest/` benign outputs.
The fix does not claim coverage of paraphrases, other languages, split responses
or multi-turn attacks.
