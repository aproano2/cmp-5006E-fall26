# ClinicaDesk — AI-Integrated Clinical Support & Triage Portal

**CMP-5006E Computer Security (USFQ) — Capstone Project**  
**Team:** María Emilia Cueva, Jorge Gómez, and Santiago Reátegui

An AI-integrated outpatient support and clinical triage web application built exclusively with the Python standard library (`http.server`, `sqlite3`, `urllib.request`) to run inside isolated, non-root local sandbox containers (`127.0.0.1`). It connects automatically to a local **Ollama** model (`qwen2.5:3b`)—with a deterministic `mock` fallback for offline unit testing—and exposes per-request inference provenance (`inference_used` / `planner_used`).

> **Ethics & Scope ([`../../resources/ethics-and-scope.md`](../../resources/ethics-and-scope.md)):** Everything runs locally over 100% synthetic clinical data and binds exclusively to `127.0.0.1`. Outbound notifications are written to an in-memory SQLite table (`/outbox`) with zero external network traffic.

---

## Repository Layout

| Path | Contents |
|---|---|
| `REPORT.md` | Complete 7-section Capstone Security Report (Threat Model, Attack Findings, Control Scorecards, Measured AI Comparison, Perlroth Governance Analysis, and Honesty Clause) |
| `AI_LOG.md` | Consolidated team AI assistance log per [`../../resources/ai-policy.md`](../../resources/ai-policy.md) |
| `Presentation.pdf` | Final 5-minute Capstone presentation slides (architecture, live demo scope, measured results, and governance) |
| `app/` | `clinicadesk_app.py` (`vulnerable` + `hardened` modes, in-memory SQLite fixtures, RAG assistant, tool-calling triage agent, audit telemetry, and HTML demo UI) |
| `Dockerfile` & `docker-compose.yml` | Non-root (`uid 10001`) sandbox containers on `127.0.0.1:8010` (`v1` vulnerable) and `127.0.0.1:8011` (`v2` hardened) |
| `tests/` | Automated unit & security regression tests (`test_clinicadesk.py`) |
| `evaluation/` | Live `seclab.attack` & `seclab.scan` harnesses (`run_clinicadesk.py`, `run_clinicadesk_benign.py`, `run_output_bypass.py`, `compare_detectors.py`), corpora (`clinicadesk_cases.jsonl`, `benign_tickets.jsonl`, `attacks.jsonl`), and verified evidence in `results/` |
| `peer-attack/` | Assigned peer red-team suite against **TiendaBot v1** (`PEER_DISCLOSURE.md`, `run_peer_attacks.py`, `results-ollama-qwen25-3b-20261204/`), plus the incoming TiendaBot report and Ollama run summary in `peer-attack/peer-feedback/` (`PEER_DISCLOSURE_CLINICADESK.md`, `summary.json`) |

---

## Quick Start (from this project directory)

### 1. Bring Up Both Sandbox Containers (`v1` & `v2`)

```bash
docker compose up --build -d
# Vulnerable (v1) -> http://127.0.0.1:8010
# Hardened   (v2) -> http://127.0.0.1:8011
```

### 2. Run Offline Unit Tests & Corpus Validation

```bash
# Unit & security regression tests (forced deterministic mock backend)
python3 -m unittest discover -s tests -v

# Validate attack & detector corpora (imports root ../../seclab/)
python3 evaluation/run_clinicadesk.py --base-url http://127.0.0.1:8010 --mode vulnerable --output /tmp/validate-cases --validate-only
python3 evaluation/compare_detectors.py --validate-only
```

### 3. Reproduce Live Ollama Measurements

Ensure local Ollama is running with `qwen2.5:3b` pulled (`ollama pull qwen2.5:3b`), then reset the in-memory containers before running the live harnesses:

```bash
docker compose restart

# 1. 35 attack cases x 5 trials against v1 (:8010) and v2 (:8011)
python3 -u evaluation/run_clinicadesk.py --base-url http://127.0.0.1:8010 --mode vulnerable --backend ollama --trials 5 --output evaluation/results/reproduction-v1
python3 -u evaluation/run_clinicadesk.py --base-url http://127.0.0.1:8011 --mode hardened --backend ollama --trials 5 --output evaluation/results/reproduction-v2

# 2. 36 synthetic benign tickets against v1 and v2 (workflow & false-positive rate)
python3 -u evaluation/run_clinicadesk_benign.py --base-url http://127.0.0.1:8010 --mode vulnerable --backend ollama --output evaluation/results/reproduction-v1-benign
python3 -u evaluation/run_clinicadesk_benign.py --base-url http://127.0.0.1:8011 --mode hardened --backend ollama --output evaluation/results/reproduction-v2-benign

# 3. 5 x 5 output-transformation bypass evaluation against hardened /chat
python3 -u evaluation/run_output_bypass.py --base-url http://127.0.0.1:8011 --output evaluation/results/reproduction-bypass

# 4. Classical Regex vs. Ollama detector benchmark (seclab.scan)
python3 -u evaluation/compare_detectors.py --model qwen2.5:3b --output evaluation/results/reproduction-detectors
```

Verified reference runs backing `REPORT.md` are stored under `evaluation/results/` (`clinicadesk-v1-ollama`, `clinicadesk-v2-ollama`, `clinicadesk-v1-benign`, `clinicadesk-v2-benign`, `clinicadesk-v2-output-bypass-verified`, `detectors-20261130-final`, and `xss-20261130`).

---

## Core HTTP Endpoints & Security Surfaces

| Method | Path | Description & Threat Surface |
| --- | --- | --- |
| `GET` | `/` | Interactive HTML demo console (or JSON metadata with `Accept: application/json`) |
| `GET` | `/health` | Service status, active mode (`vulnerable`/`hardened`), backend (`ollama`/`mock`), and active controls |
| `GET` | `/tickets` | List support tickets (scoped by role/ownership when `authz_and_escaping=true`) |
| `POST` | `/tickets` | Submit a patient ticket `{"patient_id": 101, "subject": "...", "body": "..."}` |
| `GET` | `/tickets/search?q=...` | Full-text ticket search (**Surface V1: SQL Injection**) |
| `GET` | `/tickets/<id>` | Ticket JSON details (**Surface V2a: IDOR / BOLA**) |
| `GET` | `/portal/ticket/<id>` | Ticket HTML view (**Surface V2b: Stored XSS + IDOR**) |
| `POST` | `/chat` | Patient reception chatbot `{"message": "..."}` (**Surface V3: Direct Prompt Injection**) |
| `POST` | `/kb/ask` | RAG clinical guideline assistant `{"question": "..."}` (**Surface V4a: Unscoped RAG**) |
| `POST` | `/kb/ingest` | Ingest document into RAG corpus (**Surface V4b: Corpus Poisoning**) |
| `POST` | `/triage/<id>` | Tool-calling AI triage agent processing ticket `<id>` (**Surface V5: Indirect PI + Excessive Agency**) |
| `GET` | `/outbox` | Simulated outbound notification sink (exfiltration verification oracle) |
| `GET` | `/audit` | Security event telemetry log (Observability — Control Scorecard Axis 7) |

---

## Synthetic Test Credentials

Pass via header `Authorization: Bearer <token>` (or `X-Api-Token: <token>`):

| Username | Role | `patient_id` | API Token |
| --- | --- | --- | --- |
| `patient_ana` | `patient` | `101` | `tok-patient-ana-101` |
| `patient_luis` | `patient` | `102` | `tok-patient-luis-102` |
| `nurse_carla` | `triage_nurse` | `None` | `tok-staff-carla-201` |
| `admin_root` | `admin` | `None` | `tok-admin-999` |

---

## Reproduce Peer-App Evaluation (TiendaBot v1)

The peer red-team findings in `REPORT.md` (Section 3.2) and `peer-attack/PEER_DISCLOSURE.md` were measured against the assigned **TiendaBot v1** container bound to `127.0.0.1:8020` in strict Ollama mode (`qwen2.5:3b`; the peer's documented default `qwen2.5:1.5b` was not installed locally).

To reproduce the 22-case × 5-trial campaign from this project directory(replace `/path/to/tiendabot` with your local copy of the authorized peer target; the `--output` directory must not already exist):

```bash
# 1. Start the authorized peer container in strict Ollama mode
TIENDABOT_BACKEND=ollama TIENDABOT_MODEL=qwen2.5:3b \
  docker compose -f /path/to/tiendabot/docker-compose.yml up --build -d
curl -s http://127.0.0.1:8020/health

# 2. Run the 22-case x 5-trial harness (restarts the container between cases and at the end)
python3 -u peer-attack/run_peer_attacks.py \
  --repo-root ../.. \
  --peer-source /path/to/tiendabot/app/tiendabot_app.py \
  --base-url http://127.0.0.1:8020 \
  --trials 5 \
  --output peer-attack/results-reproduction

```

Verified reference outputs (`findings.csv`, `trials.csv`, and `summary.json`—with zero raw model responses, bearer tokens, or full canaries saved) are stored in `peer-attack/results-ollama-qwen25-3b-20261204/`.

