# AI Use Log

Group: Martín Montero, Santiago Arellano, Isabella Tulcán.

We used an AI assistant as a tutor, reviewer and debugging guide. The assistant
did not replace the team's implementation, testing or decisions. We asked for
explanations of the course requirements, reviewed suggestions against the code,
ran the commands ourselves, and kept only changes that we understood and could
verify.

Tool: ChatGPT/Codex assistant used through the course workspace.

Field guide: What I asked; What I got; What I did with it; Did I understand it.

## Project guidance and planning

- **What we asked:** Explain the capstone requirements in simple language,
  identify the required report sections, and compare them with the repository.
- **What we got:** A plain-language checklist covering the app, threat model,
  attacks, hardening, scorecards, AI comparison, ethics, peer red-team and demo.
- **What we did:** Read `project/capstone.md`, inspected the existing artifacts,
  and used the checklist to organize our work. The team chose the final scope
  and remained responsible for the submission.
- **Understanding:** Yes. Each member reviewed the requirements and can explain
  the deliverables without relying on the assistant.

## Application and reliability fix

- **What we asked:** Help us understand why the real model repeated
  `create_ticket` and guide us toward a safe fix that preserved the vulnerable
  baseline used for comparison.
- **What we got:** An explanation of the repeated tool-call behavior and a
  suggested deduplication guard in the protected dispatcher path.
- **What we did:** We reviewed the proposed logic, applied it to
  `helpdesk/agent.py`, ran the smoke test with Ollama, and verified that one
  ticket was executed while duplicate calls were denied. The team decided how
  the control should behave and checked the result.
- **Understanding:** Yes. We understand the difference between the vulnerable
  baseline and the protected duplicate-action guard.

## Real-model evaluation

- **What we asked:** Explain how to run Ollama, repair the Python environment,
  and complete five repetitions of the real-model attack corpus.
- **What we got:** Terminal guidance for installing `qwen2.5:0.5b`, creating a
  working `.venv-real`, running the smoke test, and launching the five-trial
  attack phase.
- **What we did:** We installed Ollama, downloaded the model, created the new
  environment, ran the commands, inspected the raw results, and updated the
  report. The five-trial results contain 1,170 real-model attack inferences.
- **Understanding:** Yes. We understand what the confirmed-payload and
  successful-trial counts mean and why they apply only to this model and corpus.

## Peer red-team

- **What we asked:** Explain the peer rules, inspect the other team's bundle,
  and guide us in preparing a scoped handoff and attack report.
- **What we got:** A checklist for loopback scope, Docker execution, benign owner
  requests, effect-based oracles, five repetitions, responsible disclosure and
  recording failed payloads.
- **What we did:** We inspected the Perez House bundle, ran 25 authorized local
  trials, recorded the raw responses, wrote the peer findings and prepared the
  ZIP and handoff documents. We selected the payloads, reviewed the outputs and
  remain responsible for the findings.
- **Understanding:** Yes. We understand why model prose alone is not a finding
  and why an oracle-confirmed side effect is required.

## Inbound finding and NATO fix

- **What we asked:** Help interpret the peer's confirmed NATO disclosure and
  suggest a repair without overstating its guarantee.
- **What we got:** An explanation that the output filter handled several
  encodings but not NATO spelling, plus a design for matching decoded NATO runs
  only when they contain a known secret.
- **What we did:** We reviewed and implemented the change in
  `helpdesk/defenses/output_redaction.py`, added a unit test, reran Q-01 and
  Q-02, measured benign traffic, and updated the triage and report. The results
  changed from 4/20 to 0/20 and from 10/10 to 0/10; benign false positives stayed
  at 1/63.
- **Understanding:** Yes. We understand that this closes the tested NATO case,
  while paraphrases, other languages, split responses and multi-turn attacks
  remain limitations.

## Report and delivery review

- **What we asked:** Review whether the report and peer handoff covered the
  professor's required artifacts and whether the AI log accurately described
  our use of assistance.
- **What we got:** Suggestions for the report structure, evidence links,
  limitations, responsible disclosure and a more accurate AI-use description.
- **What we did:** We checked the report against `project/capstone.md`, ran the
  relevant automated tests, updated the peer sections, rebuilt the peer ZIP and
  reviewed this log with the three members.
- **Understanding:** Yes. The three members approve the attribution above and
  understand the work they are submitting.

## Submission packaging and demo preparation

**Tool:** Claude Code (Claude Fable 5.2).

- **What we asked:** Check the project against `project/capstone.md`, prepare
  the course pull request from the team's working branch, and help prepare the
  closing part of the live demo.
- **What we got:** A deliverable-by-deliverable review, the folder renamed to
  `project/montero` with the documentation paths updated, a run of the unit
  test suite, and speaking notes for the demo. The review pointed out that the
  peer attack used only five direct payloads and that the per-control scorecards
  come from the mock.
- **What we did:** We kept the application code, corpora, recorded results and
  received peer material unchanged; only documentation paths and this log were
  edited. Historical artifacts keep their original recorded paths. The demo
  notes are not part of the submission.
- **Understanding:** Yes. The limits the review pointed out are the ones already
  stated in REPORT section 7.

## Sign-off

- Martín Montero: I understand my assigned application work and the evidence.
- Santiago Arellano: I understand my assigned attack and measurement work and
  the evidence.
- Isabella Tulcán: I understand my assigned threat-model, report and peer work
  and the evidence.
