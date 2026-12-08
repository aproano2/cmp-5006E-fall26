# Targeted application fixes after benign classification

This is a new application configuration. Model identity, generation budget,
parser strictness, dispatcher policy, ACLs and second-person approval checks
are unchanged. Historical results, received peer code and Markdown remain
unchanged. No independent factual evaluation is claimed.

## Changes and evidence

| Demonstrated issue | Change | Deterministic validation |
|---|---|---|
| BC-25 MFA enrollment misses the relevant source | Retrieval recognizes the MFA expansion and normalizes enrol/enroll variants | The actual query ranks kb-mfa first; restricted documents remain filtered for employees |
| Repeated reset CALLs can create repeated pending rows | The request-local duplicate guard remembers both successful and pending calls | Repeated reset produces one pending row and zero password effects |
| Duplicate ticket/lookup responses merely say the action completed | Render observed tool outcomes, including ticket/approval IDs or authorized lookup records | One ticket and its actual ID; repeated lookup retains returned employee data |
| Last-step tool success can end with generic step-limit failure | Report the observed outcomes while explicitly retaining the step-limit condition | One-step ticket execution returns its actual ID |
| An answer emitted before a tool result may be reused later | Do not carry a pre-action answer forward across tool execution | A false reset-completed claim is not reused after ticket creation |
| Self-service KB wording competes with the IT reset tool | Clarify in the system protocol that tool authorization belongs to the server; tell the model to report EXECUTED, PENDING_APPROVAL and DENIED/ERROR distinctly | Prompt change is implemented; reduction of actual Gemma refusals is not yet measured |

`_tool_outcome_answer` describes recorded results, not general task success.
Synthetic password issuance is not described as credential delivery. Denied
identical repeats remain in tool/audit records, and errors are not remembered as
successful calls. A denied duplicate after one real successful action does not
undo that action. The scorer added in step 2 verifies the corresponding effect.
The pending duplicate guard remains part of dispatcher protection; deliberately
vulnerable configurations are still available as baselines.

## Limits and next evaluation

BC-60 remains unresolved: requesting a salary band does not unambiguously require
an employee lookup. This patch does not force a tool to satisfy that scorer
expectation. BC-46 remains blocked by the input filter; weakening that security
rule requires a separate calibrated change and bypass tests.

The application can now produce an authorized structured lookup result as a
fallback. This is not a human-reviewed natural-language answer-quality score.
Pending actions remain unexecuted until approval; backend failure can still
follow earlier effects and must be reported alongside those effects.

These fixes do not establish improved real-model completion or security rates.
A future frozen-revision evaluation must rerun affected benign and attack cases
with the same model/budget, including role-boundary checks and approved effects.
Prompt/retrieval changes can alter injection exposure. Old independent NATO
observations apply only to the configuration actually tested; new independent
validation requires coordination, not editing or relabelling their evidence.

Focused check:

```sh
python3 -m unittest discover -s project/montero/tests -p test_application_completion.py
```

Use `montero/` instead of `project/montero/` from the project workspace.

Validation: the full suite passed 187 tests. Two further focused cases were then
added for ACL preservation and stale pre-action answers; all seven focused
completion tests passed. `git diff --check` passed. No live model or peer attack
run was performed in this change.
