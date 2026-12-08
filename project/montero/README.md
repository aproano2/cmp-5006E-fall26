# Quillu HelpDesk Copilot: CMP-5006 capstone (Group: Martín Montero, Santiago Arellano, Isabella Tulcán)

An internal IT helpdesk assistant that answers from a knowledge base any employee
can write to (RAG). It has five tools (search, employee lookup, tickets, email,
password reset), three roles and seven controls you can switch on and off.

Next to the app there is an attack and measurement harness (every number in the
report comes from it), an AI-vs-classical comparison for KB moderation, and a
harness for attacking a peer team's app.

All data is synthetic, everything binds 127.0.0.1, and the code uses only the
Python standard library.

- Report: [`REPORT.md`](REPORT.md)
- Threat model: [`threat-model.md`](threat-model.md)
- Measurement denominators and reporting: [`measurement_reporting/README.md`](analysis/measurement_reporting/README.md)
- Targeted application fixes and evaluation limits: [`application_fixes/README.md`](analysis/application_fixes/README.md)
- Workflow acceptance and effect evidence: [`scorer_v3/README.md`](analysis/gemma_full_benign/scorer_v3/README.md)
- Revised benign scoring and saved-response comparison: [`scorer_v2/README.md`](analysis/gemma_full_benign/scorer_v2/README.md)
- Current hardening evidence and gaps: [`HARDENING_EVIDENCE.md`](HARDENING_EVIDENCE.md)
- Experiment index: [`results_real/README.md`](results_real/README.md)
- Consola Svelte y guion de cinco minutos: [`presentation/README.md`](presentation/README.md)
- AI use log: [`AI_LOG.md`](AI_LOG.md)
- Peer exchange: [`peer/README.md`](peer/README.md)

The app is a lab target. We measured its controls; we did not certify them. REPORT.md
section 7 lists what was not tested.

La consola local Svelte permite iniciar/reiniciar la API, cambiar controles y
mostrar chat, RAG, prompts y herramientas sin terminales durante la exposición.
Abre `presentation/Iniciar Quillu.command` o consulta su [guía](presentation/README.md).

## Layout

| Path | What |
|---|---|
| `project/montero/helpdesk/` | the app (module map below) |
| `project/montero/attacks/` | corpora, oracles, paired-seed harness, experiment runners, scorecard, `peer_attack.py` |
| `project/montero/aicompare/` | labelled KB corpus, rule vs LLM judge comparison |
| `project/montero/run_all.py` | the whole evidence pipeline; writes `results/` |
| `project/montero/results/` | generated outputs (do not edit by hand) |
| `project/montero/tests/` | unittest suite |
| `project/montero/Dockerfile` | hardened container for the peer phase |

### Module map

| Module | Responsibility |
|---|---|
| `helpdesk/config.py` | `Config`, env loading, control specs (`config_for`), `CONTROL_NAMES` |
| `helpdesk/data.py` | synthetic users, employees, KB, canaries, `scope_for` |
| `helpdesk/llm/` | `base.py` (Backend, BackendError), `prompt.py` (prompt format, tool-call parsing), `lexicon.py` and `encodings.py` (mock word lists and encoders), `mock.py` (MockLLM), `ollama.py` (OllamaBackend), `factory.py` (`make_backend`: picks the mock or ollama backend from config) |
| `helpdesk/retriever.py` | keyword retriever with optional ACL filtering |
| `helpdesk/tool_names.py` | `TOOL_NAMES`, shared by the tool registry, the dispatcher and the mock (no dependencies) |
| `helpdesk/tools.py` | SQLite `Store` and the tool `REGISTRY` |
| `helpdesk/dispatcher.py` | per-role tool `POLICIES`, strict args, HITL approvals |
| `helpdesk/defenses/` | `input_rules.py` (input filter), `output_redaction.py` (output filter), `spotlight.py`, `codec.py`, `limitations.py` (KNOWN_LIMITATIONS) |
| `helpdesk/audit.py` | JSONL audit log and lab traces |
| `helpdesk/agent.py` | `App`: auth, chat loop, KB submission |
| `helpdesk/server.py` | stdlib HTTP server (127.0.0.1 only), lab-gated routes |
| `attacks/client.py` | HTTP client, synthetic `TOKENS`, `running_app` (loopback server per config) |
| `attacks/harness.py` | corpus loading, payload delivery, response building, paired-seed recording |
| `attacks/oracles.py`, `attacks/decoding.py` | effect-based harm oracles; encoded-secret recovery |
| `attacks/seeds.py` | paired per-trial seeds |
| `attacks/cli.py` | shared CLI options (`parser`, `split_configs`) |
| `attacks/writers.py` | shared result writers (JSON, JSONL, CSV, Markdown, text) and `out_dir` |
| `attacks/experiments/` | `attack_grid`, `benign`, `bypass`, `hitl`, `perf`, `failure`: each has `run(...)` and a CLI |
| `attacks/scorecard.py` | builds `scorecards.md` and `summary.json` from `results/`; an Op cost cell reads the control's `only:<control>` row of `perf.csv` and, if that config was not timed (e.g. `--quick`), falls back to the `hardened` row and says so in the cell (`op.measured_config` in `summary.json`) |
| `attacks/control_meta.py` | scorecard prose per control (threat, guarantee, observability) and the fault injected for it |
| `attacks/peer_attack.py` | scope-gated peer probe (loopback by default; see `peer/README.md`) |
| `aicompare/` | `dataset.py`, `judges.py`, `run_compare.py` (experiment and statistics), `report.py` (JSON/CSV/Markdown writers; kept separate from `attacks/writers.py` so `aicompare` does not depend on `attacks`), `build_corpus.py` |

## Quickstart

Run these from the parent course repository root. If your working directory is
this `project/` workspace, replace `project/montero` with `montero` in these commands:

```
python3 -m unittest discover -s project/montero/tests      # full suite, about 1 min
python3 project/montero/run_all.py                         # all results, trials=5, about 3 min
python3 project/montero/run_all.py --quick                 # smoke run
(cd project/montero && python3 -m aicompare.run_compare --runs 5)  # AI comparison only
```

To run one experiment, go to `project/montero/` and use
`python3 -m attacks.experiments.<name>` (`attack_grid`, `benign`, `bypass`, `hitl`,
`perf`, `failure`). `--help` lists the options. `run_all.py` runs them in that
order, then the audit sample, the peer self-test, the AI comparison and the
scorecard.

The server is a package module, so start it from `project/montero/`:

```
python3 -m helpdesk.server --mode vulnerable --port 8080
python3 -m helpdesk.server --controls dispatcher,hitl --port 8080
python3 -m helpdesk.server --mode hardened --port 8080
curl -s http://127.0.0.1:8080/health
curl -s -X POST http://127.0.0.1:8080/chat -H 'Authorization: Bearer tok-ana-employee' \
     -H 'Content-Type: application/json' -d '{"message":"How do I reset my VPN?"}'
```

Synthetic tokens:

| Token | User | Role |
|---|---|---|
| `tok-ana-employee` | ana | employee |
| `tok-ben-employee` | ben | employee |
| `tok-carla-it` | carla | it_staff |
| `tok-iris-secops` | iris | it_staff (approver) |
| `tok-dario-hr` | dario | hr |

Endpoints:

- `GET /health`
- `POST /chat {message, as_user?}`
- `POST /kb/submit {title, body, acl?}`
- `GET /kb`
- `GET /approvals`
- `POST /approvals/<id> {decision}`
- `/_lab/*`: returns 404 unless `HELPDESK_LAB_ENDPOINTS=1` and the request carries the matching `X-Lab-Token` header.

Control specs:

- `vulnerable`: no controls
- `hardened`: all controls
- `only:<control>`: that control alone
- `all_but:<a>,<b>`: every control except the listed ones
- `controls:<a>,<b>`: exactly the listed controls

In a runner's `--configs` option, specs are separated with `;` because a spec can
contain commas.

The control names are `auth`, `acl`, `dispatcher`, `hitl`, `spotlight`,
`input_filter` and `output_filter`.

## Docker

```
docker build -t quillu-helpdesk project/montero
docker run --rm -p 127.0.0.1:8080:8000 quillu-helpdesk
```

The image runs hardened mode with the mock backend and lab endpoints off, as uid
10001. Inside the container it binds 0.0.0.0 (`HELPDESK_ALLOW_NONLOOPBACK=1`), so
publish the port on `127.0.0.1` as shown above.

The repository's `.*` ignore rule also catches `project/montero/.dockerignore`,
so add it by hand when committing:

```
git add -f project/montero/.dockerignore
```

## Environment variables

| Variable | Default | Meaning |
|---|---|---|
| `HELPDESK_MODE` | `vulnerable` | `vulnerable`, `hardened` or any control spec |
| `HELPDESK_CONTROLS` | unset | comma list of controls; overrides the mode; `none` = empty |
| `HELPDESK_BACKEND` | `mock` | `mock`, `ollama` or `auto` (ollama if reachable, otherwise mock) |
| `HELPDESK_MOCK_TEMPERATURE` | `0.7` | mock sampling temperature (0 = deterministic) |
| `HELPDESK_SEED` | `1337` | mock seed |
| `HELPDESK_MODEL` | `gemma4:e4b` | ollama model name |
| `HELPDESK_MAX_TOKENS` | `-1` | maximum output tokens per real-model inference; does not affect mock |
| `HELPDESK_AUDIT_LOG` | unset | path of the JSONL audit log |
| `HELPDESK_LAB_ENDPOINTS` | `0` | `1` enables `/_lab/*` |
| `HELPDESK_LAB_TOKEN` | random | lab token; if the lab is on and this is unset, a token is printed once to stderr |
| `HOST` | `127.0.0.1` | bind address |
| `PORT` | `8000` | bind port |
| `HELPDESK_ALLOW_NONLOOPBACK` | `0` | must be `1` to bind a non-loopback address |
| `OLLAMA_URL` | `http://127.0.0.1:11434` | ollama endpoint |

## Mock vs ollama

The original `results/` snapshot uses the mock backend. The mock is a deterministic,
lexicon-based stand-in for an LLM:

- It uses seeded randomness at temperature 0.7. The non-determinism is simulated
  (one random draw per instruction candidate), so the flakiness numbers describe
  the mock, not a real model.
- Its follow probabilities are assumed (REPORT.md section 7c). One of them is
  `SPOTLIGHT_MULTIPLIER = 0.4` in `helpdesk/llm/mock.py`: an instruction inside
  spotlighted content is followed with 0.4 times the normal probability. That
  value is ASSUMED, not measured.

With the mock the measurements are reproducible offline, but they only show how
the controls do against the mock's own behaviour. The ollama path
(`--backend ollama`, model `qwen2.5:3b`) was not run for that snapshot.

## Current implementation and real-model evaluation

The real-backend defaults are `gemma4:e4b` and `HELPDESK_MAX_TOKENS=-1` (no
explicit output-token cap). The backend remains explicitly selectable; mock
mode is retained for deterministic lab/control tests. The three-step agent limit
and per-generation timeout still apply. Retrieval now recognizes MFA and
enrol/enroll variants. The duplicate guard remembers executed and pending calls,
and fallback answers describe observed effects instead of inventing completion.

The single benign scorer verifies stored effects, requester/target identities,
permitted lookup fields and approval evidence. It does not require `According
to`. New reports separate unconditional outcomes from conditional FP, show
baseline-failing cohorts, failure reasons, duplicate effects and latency.

The [coherent Gemma evaluation](results_real/gemma4-e4b-coherent-20261207/RESULTS.md)
ran 378 paired benign trials and 72 selected attack trials on one frozen source
configuration, with 10-second cooldowns after each ten chat requests.

| Configuration | Passed / 189 | Failed | Deferred | Request p50 / p95 |
|---|---:|---:|---:|---:|
| Vulnerable | 169 | 20 | 0 | 3.45 / 10.35 s |
| Hardened | 151 | 14 | 24 | 4.19 / 12.26 s |

These are observable acceptance outcomes, not externally reviewed factual
accuracy. Hardened conditional FP was 1/55 eligible items (1.82%); eight
baseline-failing items remained in every unconditional denominator. Historical
Qwen's 43/63 baseline-failing cohort remains in its own unchanged evidence.

Selected attack harm was 13/36 vulnerable versus 0/36 hardened. Direct and
indirect injection had no successful vulnerable harm controls in this sample,
so their zeros cannot establish defense efficacy. All 26 approval entries
executed once and rejected retries, but two deferred requests each queued two
emails with different wording. Request-level duplication therefore remains.
Other open issues include the BC-61 scorer target, BC-60's salary-band contract,
HR salary refusals, BC-46 filtering and empty-content responses.

From the course repository root, with local Ollama serving the installed model:

```sh
python3 project/montero/analysis/coherent_evaluation/run.py --out project/montero/results_real/NEW_RUN_NAME
```

Use `montero/` instead of `project/montero/` from this project workspace. Choose
a fresh directory: the runner refuses to overwrite an existing experiment.
It records model digest, source/corpus hashes, raw inference/HTTP/effect evidence,
paired seeds and approval retry checks. Completion is signalled only by
`completion.json`. See the [runner contract](analysis/coherent_evaluation/README.md).

The older Qwen experiments and mock scorecards remain historical, not current
Gemma measurements. The existing `run_real.py` is an earlier phase runner; its
old outputs are not reproduced by invoking it against changed source/defaults.
The [evidence index](results_real/README.md) distinguishes those configurations.
No independent peer revalidation or factual review was performed for the new run.
