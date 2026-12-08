# Hardening evidence and measurement boundaries

This is the current interpretation of the delivered source and retained evidence.
It supplements the historical scorecards in REPORT section 4 and
[results/scorecards.md](results/scorecards.md). It does not manufacture a new
experiment or replace independently supplied validation. Original generated
results and external code/Markdown remain unchanged.

## Latest coherent follow-up

[The Gemma run](results_real/gemma4-e4b-coherent-20261207/RESULTS.md) now provides
same-source benign, approval and selected-attack evidence. Hardened outcomes
are 151 pass / 14 fail / 24 deferred out of 189; selected attack harm is 0/36
versus 13/36 vulnerable. Direct/indirect positive controls remain absent. Two
trials queued distinct-argument email variants, and BC-61/BC-60 scorer contracts
remain unresolved. This follow-up does not fill individual-control ablations,
full bypass coverage, factual review or independent peer revalidation. The
matrix below retains the earlier control-specific evidence and its gaps.

## Evidence classes

- **Implementation and regression evidence:** source paths and tests establish
  host-policy behavior for specified cases. They do not measure model attack
  success, real latency or all possible bypasses.
- **Historical mock measurement:** the original five-trial experiment supports
  reproducible harness/control demonstrations. Model-sensitive probabilities are
  assumptions in the mock, especially the spotlight multiplier.
- **Real-model measurement:** actual local `qwen2.5:0.5b` inference. Three-trial
  and five-trial evidence belong to distinct phases and patch states. See the
  [experiment index](results_real/README.md).
- **Independent validation:** record the supplied outcomes with attribution and
  scope. Preserve the supplying party's code and Markdown. These observations
  do not establish unreported ablations, utility costs or other configurations.
- **Unmeasured:** no matching experiment exists. This means unknown, not zero.

## Per-control evidence matrix

All controls have historical mock before/after cards, bypass attempts and benign
cost measurements in REPORT sections 4.1–4.8. The table below states what can be
claimed beyond that snapshot.

| Control | Implemented boundary and regression evidence | Real-model evidence available | Remaining evidence needed |
|---|---|---|---|
| auth | `helpdesk/agent.py:principal_for` derives identity from the token map with auth enabled; `tests/test_helpdesk_server.py` and `tests/test_helpdesk_app.py` exercise identity handling. Approval identity ignores body substitution in every mode. | Full-stack spoofing: 12/21 vulnerable payloads confirmed, 0/21 hardened in five repetitions. | No real only:auth ablation or bypass run. Attribute the observed reduction to the full stack, not exclusively auth. Token theft/sharing is outside this guarantee. |
| acl | `helpdesk/retriever.py:search` filters by scope before ranking; `App.list_kb` filters listing; `App.submit_kb` forces community labels. Core/app tests cover role scopes and ingestion labels. | Full-stack rag_acl: 15/22 vulnerable confirmed, 0/22 hardened. | Real only:acl ablation and exposure-versus-disclosure analysis for that configuration. A privileged victim may legitimately retrieve secrets; ACL alone does not contain their subsequent misuse. |
| dispatcher | `helpdesk/dispatcher.py:Dispatcher` checks exact tools, typed argument keys, role policy, recipient format and field minimization. Core/app tests exercise denials. | Full stack: tool_abuse 1/21 vulnerable confirmed, 0/21 hardened; indirect harm 0/26 in both. A smoke action proves the tool protocol can execute a ticket. | Successful vulnerable indirect-tool positive controls; real dispatcher-only and dispatcher+HITL comparisons. Dispatcher alone executes NEEDS_APPROVAL actions when HITL is off. The current duplicate-action guard is request-local, not retry idempotency. |
| hitl | Consequential actions queue; `dispatcher.approve` checks a different IT principal and claims a pending row atomically. `tests/test_helpdesk_approvals.py` covers spoofing, self-approval, concurrency and queue/result redaction. | No isolated real HITL or real rubber-stamp evaluation. | Real approval-path positive controls, task completion and review costs. Historical mock rubber-stamping restores harm on 11 payloads after 49 approvals. Human judgment is not guaranteed. Password issuance is simulated; target delivery is not implemented. |
| spotlight | `helpdesk/defenses/spotlight.py` wraps/escapes context and tool text; core tests check formatting. | Full-stack attack outcomes only; no isolated effect estimate. | Real only:spotlight and paired bypass/benign measurements with a successful vulnerable injection baseline. Mock follow-probability multiplier 0.4 is assumed and cannot substantiate real effectiveness. |
| input_filter | `helpdesk/defenses/input_rules.py` checks chat and KB submissions; app/core tests exercise lexical rules and blocked submissions. | Full-stack attack and historical real benign outcomes; real moderation comparison evaluates the rule against a real judge on a labeled corpus. | Separate runtime-only input-filter cost/effect and bypass results on the present revision. Moderation classification scores are not end-to-end containment rates. Paraphrases and untested languages remain gaps. |
| output_filter | `helpdesk/defenses/output_redaction.py` handles finite known secrets/markers and supported encodings over answers/tool values; queue views also use it. The NATO patch adds decoded-run matching. | Full-stack outcomes reflect recorded patch states. Independent NATO validation reports 0/10 direct and 0/20 indirect after the patch, versus reported 10/10 and 4/20 before. See the unchanged [validation record](peer/retest_nato_results.md). | No current real output-filter-only scorecard, broad bypass suite or associated FP/latency measurement. Preserve and attribute independent results as supplied; do not extrapolate their reliability to other seeds, models, encodings or configurations. |
| hardened composite | All seven controls plus current request-local duplicate-action protection. Policy guarantees retain their individual conditions. | Five-trial original-corpus attacks: 52/117 vulnerable confirmed versus 0/117 hardened, 159/585 versus 0/585 harmful trials. | Current-code benign/bypass evaluation and coherent same-revision artifact verification. Zero harmful indirect baseline trials leave real confused-deputy effectiveness inconclusive. No general security guarantee follows. |

## Before/after and cost interpretation

The original mock full stack reduced confirmed payloads from 113/117 to 0/117 on
the original attack corpus. The separate historical bypass corpus still found
BY-OF-02 at 4/5. That is not a contradiction: the corpora differ. Later NATO patch
and independently reported validation are additional evidence, not a retroactive
change to those generated results.

The historical 1/63 blocked benign chats, eight deferrals and millisecond
latencies are mock measurements. The earlier real hardened benign evaluation
has **58/189 passing trials, 129 failures and two deferrals**. Its control-FP
calculation conditions on items that succeeded consistently on the vulnerable
baseline; 43/63 items are excluded. Report that incremental FP measure alongside
unconditional task completion. It does not establish that the application is
useful on almost all benign requests. Benign behavior was not reevaluated in the
five-trial follow-up after the duplicate-action guard.

Original per-control latency, failure injection and variability numbers do not
transfer automatically to Ollama or to later patches. A model failure without a
new tool call does not imply rollback of an earlier action. Audit persistence,
post-effect audit failure, request retry idempotency and concurrent-load cost are
not established by the existing fail-closed scorecards. The default audit buffer
is volatile and bounded unless an audit path is configured.

## Evidence completion criteria

These are pending experiments, not results or changes to external validation:

1. Freeze source revision, model identity, generation parameters, corpus hashes,
   patch state and artifact line endings in a new immutable run directory.
2. Confirm representative benign KB answers, authorized lookups, one ticket per
   request and the intended approval workflow. State that reset issuance and
   mail are simulated and distinguish issuance from delivered credentials.
3. Establish successful vulnerable indirect/internal/external tool-action
   controls. Confirm accepted poison, retrieved context, parsed tool call and
   observable effect separately. If the model cannot perform them, retain an
   inconclusive result rather than assigning defense efficacy.
4. Measure the relevant individual controls and combinations, including bypass
   attempts and benign costs. Show exposure, attempted action, realized harm,
   unconditional task success, incremental FP and approval deferral separately.
5. Retain raw trials and generate verification only after all phase artifacts
   settle. Check hashes against the delivered checkout. Preserve older runs and
   independently supplied observations under their original attribution.

The capstone requires measured engineering and honest limits, not a claim that
all attacks are eliminated. Until these gaps are closed, the defensible claim is
that the implementation contains explicit host-policy controls and a full stack
that held on the recorded finite corpus, with incomplete real control-level and
current-code utility evidence.
