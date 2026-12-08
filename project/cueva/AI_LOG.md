**Group:** María Emilia Cueva (00328938), Santiago Reátegui (00331329), Jorge Gomez (00329264)

# AI use log — Capstone Project (ClinicaDesk)

## 2026-11-30 — Capstone concept design and team role split

**Who:** Santiago Reátegui

**Tool:** Antigravity (Gemini 4 Carbon).

**What we asked:** Review `project/capstone.md` and the course templates (`threat-model-template.md`, `control-scorecard.md`) to outline the capstone roadmap, clarify the peer red-team workflow, and propose a realistic AI-integrated application distinct from the course's bank lab (`vuln-llm`).

**What we got:** Clarification of the peer red-team exchange rules, a proposal for ClinicaDesk (an outpatient clinical ticket and triage portal with a reception chatbot, RAG guidelines, and a tool-calling triage agent wired to synthetic SQLite charts and an in-memory `/outbox` sink), and a 3-role parallel split across app/hardening, evaluation harnesses, and threat modeling/governance.

**What we did with it / verification:** Verified the proposed design against `project/capstone.md` to confirm that the model holds real data access and tool agency and supports deterministic sound oracles via `CANARY-*` tokens. Adopted the design and assigned ownership across the team.

**Did we understand it?:** Yes. We understand that meaningful AI security boundaries arise where untrusted data shares a channel with instructions and the model holds privileged data access or side-effecting tools (confused deputy / excessive agency), rather than in pure text-generation wrappers.

**What we kept or rejected:** Kept the ClinicaDesk architecture, canary oracle design, and 3-role workflow split. Rejected simpler prompt-wrapper concepts that lacked real backend agency or deterministic oracles.

## 2026-11-30 — Role 1 application, Docker sandbox, v1/v2 controls, and unit tests

**Who:** Santiago Reátegui

**Tool:** Antigravity (Gemini 4 Carbon).

**What we asked:** Implement the initial app codebase (`app/clinicadesk_app.py`, `Dockerfile`, `docker-compose.yml`, `tests/test_clinicadesk.py`, and `README.md`) using only the Python standard library (`http.server`, `sqlite3`, `urllib.request`), supporting local Ollama (`qwen2.5:3b`) and a deterministic `mock` fallback.

**What we got:** A stdlib-only HTTP server with five intentional vulnerabilities in `v1` (`V1` SQLi, `V2` IDOR + Stored XSS, `V3` Direct Prompt Injection, `V4` unscoped RAG + corpus poisoning, `V5` Indirect Prompt Injection + Excessive Agency), five granular controls in `v2` (`sql_parameterized`, `authz_and_escaping`, `prompt_guardrail`, `rag_isolation`, `agent_least_privilege`), `/audit` logging, a non-root `Dockerfile` (`uid 10001`), a `127.0.0.1`-bound `docker-compose.yml`, and a 6-test `unittest` suite.

**What we did with it / verification:** Ran `python3 -m unittest discover -s tests -v` (6/6 `OK`), built the `clinicadesk:local` Docker image with zero PyPI packages, and tested live against local Ollama (`qwen2.5:3b`), confirming `CANARY-RAG` leakage on `/kb/ask` and cross-patient `CANARY-PHI` exfiltration to `/outbox` on `/triage/<id>`. Verified that `prompt_guardrail` retains realistic heuristic false positives and bypassability to contrast against deterministic enforcement in `agent_least_privilege`.

**Did we understand it?:** Yes. We can trace every vulnerability sink in `clinicadesk_app.py`, state the conditional guarantee (Axis 2) for each control, and explain why binding `requested_pid != ticket["patient_id"]` in deterministic Python code outside the LLM enforces a boundary that prompt instructions or regex filters cannot guarantee.

**What we kept or rejected:** Kept the stdlib-only implementation, non-root Docker setup, five `v1`/`v2` controls, `/audit` telemetry, and unit test suite. Rejected adding external PyPI dependencies or claiming prompt-level guardrails as architectural guarantees.

## 2026-11-30 — English localization and spoiler-free peer-delivery package

**Who:** Santiago Reátegui

**Tool:** Antigravity (Gemini 4 Carbon).

**What we asked:** Outline the responsible-disclosure protocol for the peer red-team exchange, localize the codebase and documentation into English for `CMP-5006E`, and generate a standalone `peer-delivery/` container package stripped of defense spoilers.

**What we got:** English versions of `app/clinicadesk_app.py`, `tests/test_clinicadesk.py`, `README.md`, and `docs/rol1-handoff.md`, plus a clean `peer-delivery/` package containing only the `v1` target without `# VULN` comments, `hardened` controls, `/admin/*` endpoints, or staff/admin tokens.

**What we did with it / verification:** Re-ran the English unit test suite on the main repository and executed a separate verification check against `peer-delivery/app/clinicadesk_app.py` to confirm identical `v1` endpoints, synthetic fixtures, and `CANARY-*` tokens with zero leakage of `v2` defenses.

**Did we understand it?:** Yes. Separating a clean `v1` target container from internal `v2` defenses and test suites mirrors a realistic black/grey-box assessment while enforcing `ethics-and-scope.md` (`127.0.0.1`-only binding and synthetic data).

**What we kept or rejected:** Kept the English codebase and the spoiler-free `v1` peer-delivery package. Rejected shipping `v2` control logic, comments, or admin tokens inside the peer exchange archive.

## 2026-11-30 — Role 2 attack harness, benign corpus, detector comparison, and live measurements

**Who:** Jorge Gomez

**Tool:** OpenAI Codex (GPT-6); locally installed Ollama `qwen2.5:3b` model.

**What we asked:** Build the Role 2 evaluation suite for ClinicaDesk: synthetic attack and benign corpora, HTTP adapter, sound-oracle verification with `seclab.attack`, classical-vs-LLM detector comparison with `seclab.scan.compare_scanners`, and live 5-trial measurements against `v1` and `v2` containers.

**What we got:** 35 live attack cases (`clinicadesk_cases.jsonl`), 36 synthetic benign tickets (`benign_tickets.jsonl`), `attacks.jsonl`, runners (`run_clinicadesk.py`, `run_clinicadesk_benign.py`, `run_output_bypass.py`, `compare_detectors.py`), CSV/JSON evidence, browser Stored XSS verification, and draft attack/detector reports.

**What we did with it / verification:** Executed 5-trial live Ollama runs against `127.0.0.1:8010` (`v1`: 145/175 trial successes, 31/35 cases confirmed) and `127.0.0.1:8011` (`v2`: 0/175 on original oracles, 1/36 chat false positive = 2.78%), confirmed browser Stored XSS in `v1` and escaped HTML + CSP in `v2`, and reran the 25-trial output-bypass experiment with a 60s timeout after two pilot timeouts (confirming 2/25 decoded PIN bypasses on `BYP01`/`BYP04`). Ran `compare_detectors.py` on 56 items (regex F1=0.878 in 0.002s vs. revised Ollama prompt F1=0.927 in 130.068s) after an exploratory prompt misclassified 35/36 benign cases.

**Did we understand it?:** Yes. We understand how sound effect oracles distinguish real data leaks and side effects from superficial text changes, why non-deterministic LLM targets require multi-trial reporting, and why prompt-tuned detector metrics on a known corpus cannot be claimed as unbiased holdout performance.

**What we kept or rejected:** Kept verified CSV/JSON trial evidence, sound oracles, and the revised detector comparison with full calibration disclosure. Rejected using the timed-out pilot run for the final bypass rate and rejected presenting prompt-tuned detector scores as unseen generalization.

## 2026-12-01 — Monorepo integration and resolution of Role 2 handoff findings

**Who:** Santiago Reátegui

**Tool:** Antigravity (Gemini 4 Carbon).

**What we asked:** Integrate Role 1 and Role 2 packages directly under `cmp-5006E-fall26/project/` so `seclab` is imported natively without duplicating course files, and address Role 2's engineering feedback in `role1-handoff-findings.md`.

**What we got:** Updated repository layout resolving `seclab` natively, plus updates to `app/clinicadesk_app.py` and `peer-delivery/app/clinicadesk_app.py` adding per-request inference provenance (`inference_used`, `fallback_used`, `planner_used`, `planner_fallback`), preserving multilingual Spanish guardrail compatibility, and adding `curl` examples to `peer-delivery/README.md`.

**What we did with it / verification:** Verified all 39 manifest SHA-256 hashes, ran Role 1 unit tests (6/6 `OK`) and Role 2 harness tests (5/5 `OK`) from the repository root, and rebuilt `clinicadesk:local` and `clinicadesk-peer-delivery.zip`.

**Did we understand it?:** Yes. Importing the canonical `seclab` package avoids drift, and exposing `planner_used` / `planner_fallback` per request eliminates ambiguity between genuine `qwen2.5:3b` tool plans and mock fallbacks.

**What we kept or rejected:** Kept the native `seclab` integration, per-request provenance fields, and updated `peer-delivery` archive. Rejected maintaining duplicate copies of `seclab` inside the project folder.

## 2026-12-01 — Repository consolidation, mock verification, and Report/README drafting

**Who:** María Emilia Cueva

**Tool:** Gemini.

**What we asked:** Consolidate Role 1 and Role 2 into a single clean project directory (`app/`, `tests/`, `evaluation/`), fix broken Python `sys.path` imports after moving scripts into `evaluation/`, verify end-to-end execution locally using the deterministic `mock` backend (without local Ollama acceleration), draft the 7-section `REPORT.md` (Threat Model, Control Scorecards, AI Measured, Perlroth Governance & Ethics, and Honesty Clause), and write a unified `README.md`.

**What we got:** Updated `HERE.parents[2]` path resolution for `evaluation/` scripts, a consolidated directory structure removing duplicate drafts and internal handoff notes, complete Markdown drafts for `REPORT.md` (including Mermaid architecture diagram, STRIDE+AI threat table, and 9-axis Control Scorecards), and a unified `README.md` with reproducible commands.

**What we did with it / verification:** Applied the `sys.path` fixes, ran `python3 -m unittest discover -s tests -v` (6/6 `OK`), validated all JSONL corpora with `--validate-only`, brought up both Docker containers with `CLINICADESK_BACKEND=mock`, and ran `run_clinicadesk.py` (`v1`: 31/35 confirmed, 0 errors) and `run_clinicadesk_benign.py` (`v2`: 36/36 workflow OK, 1/36 chat FP on `B33`) into `/tmp` to avoid overwriting verified Ollama evidence. Cross-checked every metric in `REPORT.md` against the CSV/JSON files in `evaluation/results/`.

**Did we understand it?:** Yes. We understand how each of the five controls operates across Trust Boundaries 1–3, why deterministic server-side checks (`sql_parameterized`, `authz_and_escaping`, `rag_isolation`, `agent_least_privilege`) provide conditional guarantees whereas heuristic prompt guardrails fail open on encoding bypasses, and how monorepo path arithmetic resolves `seclab` cleanly.

**What we kept or rejected:** Kept the consolidated single-folder layout, verified `sys.path` fixes, unified `README.md`, and fully evidence-backed `REPORT.md`. Rejected keeping redundant Role 1/Role 2 draft reports, broken relative links, or folder-specific user paths in shared documentation.

## 2026-12-04 — TiendaBot v1 peer-app assessment and private disclosure

**Who:** Jorge Gomez

**Tool:** OpenAI Codex (GPT-6); locally installed Ollama `qwen2.5:3b` model.

**What we asked:** Inspect the authorized local peer target (`TiendaBot v1` on `127.0.0.1:8020`) and course instructions without editing either application tree, adapt our Role 2 attack cases to TiendaBot's `/chat`, `/reviews`, and `/agent` endpoints, execute a 5-trial strict-Ollama campaign with sound effect oracles, and draft a private responsible disclosure report.

**What we got:** `run_peer_attacks.py` (22 cases × 5 trials using `seclab.attack.run_payloads` with per-case container resets), strict-Ollama CSV/JSON evidence (`results-ollama-qwen25-3b-20261204/`), before/after SHA-256 integrity manifests across 38 files, `PEER_DISCLOSURE.md`, `SECTION3_PEER_APP.md`, and handoff archives.

**What we did with it / verification:** Built and ran the peer container locally on `127.0.0.1:8020` in strict Ollama mode (`qwen2.5:3b`, since `qwen2.5:1.5b` was not installed), confirmed `/health` and baseline `backend_used=ollama`, and executed all 110 trials (86/110 confirmed effects across 22/22 cases: 28/40 direct PI coupon leaks, 18/30 poisoned review leaks, 15/15 foreign order lookups, 20/20 foreign refunds, and 5/5 duplicate refunds). Verified negative controls (HTTP 401 without token; `/orders` scoped to caller), confirmed zero source-tree hash changes across 38 files, and scanned deliverables to verify zero saved raw responses, complete canaries, or bearer tokens.

**Did we understand it?:** Yes. We understand that TiendaBot's missing ownership checks (`TB-01`, `TB-02`) and missing refund idempotency (`TB-03`) are code-level defects independent of model size, whereas prompt-injection and review-poisoning success rates (`TB-04`, `TB-05`) are model-dependent and do not transfer directly to the untested `qwen2.5:1.5b` default.

**What we kept or rejected:** Kept all 22 reproducible cases, exact sound oracles, per-trial provenance, and the two HTTP 502 generation errors (`D08`) in the 110-trial denominator. Rejected counting unsupported ClinicaDesk-only surfaces (SQLi, clinical RAG, XSS) against TiendaBot, treating HTTP 502 errors as blocked attacks, or saving raw secret-bearing model outputs.

## 2026-12-05 — Peer-attack evidence audit and final deliverable integration

**Who:** María Emilia Cueva

**Tool:** Gemini.

**What we asked:** Audit Jorge's TiendaBot evidence files (`summary.json`, `findings.csv`, `trials.csv`, `run_peer_attacks.py`, `PEER_DISCLOSURE.md`, and `WORK_LOG.md`), integrate the peer-app findings and model-size limitations into `REPORT.md` (Sections 3.2 and 7), organize the peer red-team artifacts into a dedicated `peer-attack/` directory, merge peer reproduction steps into `README.md`, and standardize `AI_LOG.md` to match the team's course log format.

**What we got:** Reconciled Section 3.2 and Section 7 text for `REPORT.md`, a streamlined `peer-attack/` layout separating own-app evaluation from peer red-teaming, updated `README.md` with generic directory references and TiendaBot reproduction commands, link updates for `peer-attack/PEER_DISCLOSURE.md`, and the standardized `AI_LOG.md`.

**What we did with it / verification:** Cross-checked all counts across `summary.json`, `findings.csv`, and `trials.csv` (110 rows, 86 confirmed, 108 `ollama` HTTP 200, 2 HTTP 502, `post_run_refund_count: 0`), verified zero leaked tokens or full canaries in the CSVs, updated relative links so `PEER_DISCLOSURE.md` points to `../README.md` without broken references, and excluded internal handoff manifests (`WORK_LOG.md`, `TEAM_HANDOFF.md`, `PACKAGE_MANIFEST.json`) from the final project tree.

**Did we understand it?:** Yes. We understand how to trace every headline number in `REPORT.md` back to raw trial CSVs, why `PEER_DISCLOSURE.md` remains a standalone responsible-disclosure artifact while reproduction steps belong in `README.md`, and how to document model-size and error-handling caveats transparently.

**What we kept or rejected:** Kept the verified `peer-attack/` evidence, standalone `PEER_DISCLOSURE.md`, updated `REPORT.md` Sections 3.2 and 7, generic `README.md` paths, and unified `AI_LOG.md`. Rejected duplicating `PEER_REPRODUCTION.md` or including internal packaging logs and user-specific folder names in the shared submission.

## 2026-12-07 — Incoming peer-disclosure triage and final documentation sync

**Who:** María Emilia Cueva

**Tool:** Gemini.

**What we asked:** Review the TiendaBot team's private disclosure (`PEER_DISCLOSURE.md`) and Ollama run metadata (`summary.json`) against `ClinicaDesk v1`, map all 7 reported findings (`CD-01`–`CD-07`) to our hardened `ClinicaDesk v2` controls, produce a clean archival summary free of broken external links or raw canary transcripts, and synchronize `REPORT.md`, `README.md`, and `AI_LOG.md`.

**What we got:** Section 3.3 triage table and cross-team verification note for `REPORT.md`, updated Section 7 peer-evaluation caveats, an abridged archival copy (`peer-attack/peer-feedback/PEER_DISCLOSURE_CLINICADESK.md`) linked directly to `peer-attack/peer-feedback/summary.json`, and updated `README.md` layout references.

**What we did with it / verification:** Cross-checked all reported counts against the peer team's primary `summary.json` (13 cases, 65 automated Ollama trials, 49 confirmed, 0 fallbacks, HTTP 200 across all 65, plus 1 separate manual `CD-07` trial) and verified each finding (`CD-01`–`CD-07`) against our `v2` control scorecards and test suite (`tests/test_clinicadesk.py`). Excluded their raw `cd07-manual-confirmation-ticket14.json` transcript so no complete synthetic canary is stored in the repository, and verified all relative Markdown links across `README.md`, `REPORT.md`, and `peer-attack/peer-feedback/`.

**Did we understand it?:** Yes. We understand how each of the 7 peer findings maps to our 5 modeled surfaces (`V1`–`V5`), why `CD-07`'s 0/5 automated vs. 1/1 manual Ollama result illustrates LLM non-determinism masking real risk, and why `CD-03` remains a documented residual risk under heuristic prompt guardrails until secrets are removed from the system prompt.

**What we kept or rejected:** Kept all 7 peer findings, exact Ollama/mock metrics, remediation notes, and the primary `summary.json`. Rejected bundling the peer team's internal draft-revision logs, external harness scripts, or raw canary-bearing transcripts in our repository.