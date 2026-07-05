# Sentinel — Team Handoff

> **Phase Owner:** Zuhaib — Hardening pass baseline infrastructure and full project spec.
> **For:** Three teammates joining cold — read this before touching any file.

---

## What is this project?

Sentinel is an AI-driven Cyber Resilience platform built for the hackathon challenge:
**"AI-Driven Cyber Resilience for Critical National Infrastructure."**

The idea: build a closed-loop SOC (Security Operations Centre) pipeline that automatically
detects suspicious behaviour, maps it to known attack techniques, reasons about what's
happening using an LLM, and triggers containment actions — with a human approval gate for
anything high-impact. Everything is visible in a live dashboard.

This is not a signature-based intrusion detection system. It uses unsupervised machine
learning (IsolationForest) to detect behavioural anomalies — so it can catch attack patterns
it's never seen before, not just ones in a signature database.

---

## Project structure at a glance

```
ET/
├── backend/                        ← Python / FastAPI server
│   ├── main.py                     ← API layer — wires everything together
│   ├── data_generator.py           ← Generates simulated live telemetry for the demo
│   ├── anomaly_engine.py           ← IsolationForest anomaly detection
│   ├── mitre_data.py               ← MITRE ATT&CK technique graph
│   ├── attribution_agent.py        ← LLM reasoning + attack attribution
│   ├── orchestrator.py             ← Playbooks, approval gates, audit log
│   └── requirements.txt
├── frontend/                       ← React + TypeScript dashboard (Vite)
│   └── src/
│       ├── App.tsx                 ← Layout + 4-second polling loop
│       ├── api.ts                  ← Backend API client
│       └── components/
│           ├── EventFeed.tsx       ← Live event stream panel
│           ├── PendingApprovals.tsx ← Human approval queue
│           ├── AuditLog.tsx        ← Audit trail panel
│           └── MetricsBar.tsx      ← MTTD/MTTR comparison bar
├── .kiro/specs/sentinel-hardening/ ← Full spec (read before implementing)
│   ├── requirements.md             ← What the system must do (9 requirements)
│   ├── design.md                   ← How to build it (interfaces, DB schema, data models)
│   └── tasks.md                    ← 10 implementation tasks with verify steps
├── .env.example                    ← Template for your local .env
├── .gitignore
├── README.md                       ← Full technical setup guide
└── TEAM_HANDOFF.md                 ← This file
```

---

## Completed Infrastructure Hardening (Done, Committed, Working)

Zuhaib has completed **Phase 1: Spec and Infrastructure Setup.** This is the
planning and foundation layer that all implementation work builds on. Here's exactly
what's done:

### 1. Full specification written (.kiro/specs/sentinel-hardening/)

Three detailed documents define every aspect of the hardening work:

- **requirements.md** — 9 formal requirements with acceptance criteria covering exactly
  what each module must do, what errors it must handle, and what invariants must hold.
  Written in precise, testable language so there's no ambiguity about what "done" means.

- **design.md** — The technical blueprint. Contains Python function signatures for every
  new method, the SQLite database schema (two tables with exact column definitions), a
  Mermaid architecture diagram showing the full startup and request-handling flow, and
  9 correctness properties for property-based testing. If you're unsure how something
  should be built, this file has the answer.

- **tasks.md** — 10 implementation tasks broken into 5 dependency waves. Each task has
  a step-by-step checklist and a one-liner verify command to run when you're done.

### 2. Repository bootstrapped with correct structure

- `.gitignore` created — excludes `node_modules/`, `.env`, dataset CSV files,
  the STIX cache pickle, `venv/`, `__pycache__/`, and `sentinel.db`.
- `.env.example` created — shows every environment variable the system needs with
  descriptions and links to get free API keys.
- `backend/data/` and `backend/data/mitre_cache/` directories created.
- `requirements.txt` updated: `anthropic` removed, `google-generativeai`,
  `groq`, `requests`, and `hypothesis` added.

### 3. Original prototype committed as the starting baseline

All original prototype files are committed as-is. The prototype is a working demo —
it runs end-to-end with synthetic data and an offline LLM fallback. The hardening
tasks in `tasks.md` modify these files to replace the placeholder implementations
with real ones. Nothing is broken; it's a known starting point.

### 4. TEAM_HANDOFF.md (this file)

Written to orient teammates who are joining cold.

---

## What the original prototype does (understand this before implementing)

When you run the server as-is today, here's what actually happens:

1. **Startup:** `AnomalyEngine` trains an IsolationForest on 1,500 made-up "normal"
   events generated by `data_generator.py`. This is the baseline the anomaly detector
   uses to identify suspicious behaviour.

2. **Live ticks:** The frontend polls `POST /stream/tick` every 4 seconds.
   Each tick generates a batch of 15 synthetic events. With 15% probability, a full
   7-stage attack chain is injected into the batch (recon → initial access → persistence
   → privilege escalation → lateral movement → collection → exfiltration).

3. **Anomaly scoring:** Every event is scored by the IsolationForest. Events with a
   score above 0.6 are flagged as anomalous.

4. **Attribution:** Flagged events (and any event carrying an injected technique ID)
   are passed to the attribution agent. It looks up the technique in the MITRE ATT&CK
   graph, predicts what the attacker is likely to do next, and generates a 2–3 sentence
   campaign hypothesis. Currently uses Anthropic Claude — falls back to a template if
   no API key is set.

5. **Orchestration:** The orchestrator matches the technique to a playbook. Low
   blast-radius actions (alert, credential reset) auto-execute. High blast-radius ones
   (isolate endpoint, block traffic) go into a pending approval queue on the dashboard.

6. **Audit log:** Every automated and human decision is logged — this satisfies the
   hackathon brief's "full auditability" criterion.

**Known weaknesses in the current prototype (what the hardening tasks fix):**

| Weakness | Where it is | What's broken about it |
|---|---|---|
| Fake training data | `data_generator.py` + `anomaly_engine.py` | Baseline trained on invented numbers, not real attack patterns |
| 7-technique MITRE stub | `mitre_data.py` | Only covers our demo chain, attribution fails for any real technique |
| Hardcoded MTTD/MTTR | `main.py` | "204 days vs 3 seconds" is a made-up comparison, not measured |
| Paid LLM (Anthropic) | `attribution_agent.py` | Requires a paid API key the team doesn't have |
| In-memory state | `orchestrator.py` + `main.py` | Audit log and history vanish on every server restart |
| No error handling | everywhere in `main.py` | Bad input silently crashes the server or returns garbage |

---

## Preserved & Untouched Modules

These were not modified during the spec/infrastructure phase and must remain stable
during implementation — they are the API contract the frontend depends on:

- **`frontend/src/`** — zero changes. The dashboard works against the existing API.
  Do not change endpoint paths (`/stream/tick`, `/orchestrator/pending`, etc.) or
  remove any existing response field. The frontend is hardcoded to those shapes.
- **`data_generator.py` logic** — the demo stream functions (`generate_live_batch`,
  `generate_attack_scenario`, `generate_baseline_stream`) are unchanged. The only
  planned change is updating the module docstring to make clear it's demo-only.
- **`predict_next_techniques()` in `mitre_data.py`** — this function signature is
  unchanged. It just takes a NetworkX graph and returns successors — it will work
  with the full STIX graph exactly as it works with the 7-node stub.
- **`attribute_and_predict()` in `attribution_agent.py`** — the function signature
  and return shape must stay exactly as-is. `main.py` calls it directly.

---

## How to get running locally right now

The prototype runs as-is with no configuration. Full detail in README.md.

```bash
# Backend
cd backend
python3 -m venv venv && source venv/bin/activate
pip install -r requirements.txt
cp ../.env.example .env        # fill in keys if you have them — not required
uvicorn main:app --reload --port 8000
```

```bash
# Frontend (separate terminal)
cd frontend
npm install && npm run dev
```

Open `http://localhost:5173` — the dashboard. Open `http://localhost:8000/docs` — the
interactive API explorer (useful for testing endpoints directly).

**Environment variables** (all optional to get the server running, but needed for the
full hardened version):

| Variable | What it does | Where to get it |
|---|---|---|
| `LLM_PROVIDER` | Set to `gemini` or `groq` (blank = offline fallback) | — |
| `GEMINI_API_KEY` | Gemini API key | [aistudio.google.com](https://aistudio.google.com) — free, no billing |
| `GROQ_API_KEY` | Groq API key | [console.groq.com](https://console.groq.com) — free tier |
| `CICIDS_PATH` | Path to CICIDS2017/2018 CSV | [unb.ca/cic/datasets/ids-2017.html](https://www.unb.ca/cic/datasets/ids-2017.html) — free, ~8 GB |
| `CERT_PATH` | Path to CERT Insider Threat CSV | [kaggle.com/datasets/cinliu/cert-insider-threat](https://www.kaggle.com/datasets/cinliu/cert-insider-threat) — Kaggle account |
| `DB_PATH` | SQLite location (default: `backend/data/sentinel.db`) | Leave unset — auto-created |

---

## Implementation work — split across 3 people

All tasks are fully specced in `.kiro/specs/sentinel-hardening/tasks.md`.
Read that file for the exact step-by-step checklist and verify commands for each task.
Below is the human summary of who owns what and what they need to build.

---

### Person A — Anomaly Engine

**Branch:** `feat/anomaly-dual-signal`
**Files:** `backend/anomaly_engine.py`, `backend/data/loader.py` (new), `backend/data_generator.py`
**Spec tasks:** Task 2 (DataLoader), Task 3 (AnomalyEngine), Task 8 (docstring)

**What to build:**

**Task 2 — Create `backend/data/loader.py` (new file)**
This module loads the two real datasets. Write two functions:
- `load_cicids(path)` — reads CICIDS2017/2018 CSV files (single file or directory),
  drops NaN/infinite rows, validates the 15 required columns are present (raises
  `ValueError` with column name if missing), drops extra columns with a logged warning,
  casts numerics to float64. Returns a clean DataFrame.
- `load_cert(path)` — same pattern for the CERT Insider Threat dataset, 8 required columns.

The exact column lists, error messages, and return contracts are in `design.md → Data Models`
and `requirements.md → Requirements 1 and 2`.

**Task 3 — Extend `backend/anomaly_engine.py`**
Add 5 new methods to `AnomalyEngine` without breaking anything existing:
- `fit_network_flow(df)` — trains a dedicated IsolationForest on the 14 numeric CICIDS columns
- `score_network_flow(df)` — returns a float array in [0.0, 1.0] per row; raises `RuntimeError` if not fitted
- `fit_user_behavior(df)` — trains a dedicated IsolationForest on the 7 numeric CERT columns; raises `ValueError` on empty df
- `score_user_behavior(df)` — returns float array in [0.0, 1.0]; raises `RuntimeError` if not fitted
- `compute_entity_risk(network_score, user_score)` — weighted average of both signals; handles None for either signal; raises `ValueError` if both are None

Update `score_events` to use `compute_entity_risk` when either specialist model is fitted,
falling back to the existing single-model path if neither is fitted.

Add `network_weight=0.5` and `user_weight=0.5` to `__init__`.

**Task 8 — Update `data_generator.py` docstring only**
Replace the module docstring to clearly state this module is for demo playback only and
must not be used to train the AnomalyEngine. No logic changes.

**Key constraint:** `score_events` must still return events with `anomaly_score`, `flagged`,
and `top_features` on every event. `main.py` depends on those exact field names.

---

### Person B — Attribution Agent + MITRE Loader

**Branch:** `feat/attribution-llm-mitre`
**Files:** `backend/mitre_data.py`, `backend/attribution_agent.py`
**Spec tasks:** Task 4 (MITRELoader), Task 5 (LLM dispatcher)

**What to build:**

**Task 4 — Rewrite `load_attack_graph()` in `backend/mitre_data.py`**
Replace `build_attack_graph()` (rename it to `_build_fallback_graph()`, keep it as the
offline fallback). Implement `load_attack_graph() -> nx.DiGraph` with this logic:

- If the cache at `backend/data/mitre_cache/enterprise_attack.pkl` exists and is less than
  7 days old → load from pickle and return.
- If cache exists but is stale → try fetching from GitHub; on failure use stale cache with warning.
- If no cache → fetch from GitHub with 30s timeout; on failure use `_build_fallback_graph()` with warning.
- If pickle load fails (corrupted) → log warning, delete file, re-fetch.

Fetch URL: `https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json`

Parse: filter STIX objects for `type == "attack-pattern"`, extract `external_references[0].external_id`
(the T-number), `kill_chain_phases[0].phase_name` (tactic), `name`. Add `parent_id` to
sub-technique nodes (anything with a dot in the T-number, e.g. `T1059.001` → `parent_id = "T1059"`).
Save the parsed graph to cache via `pickle.dump`.

Keep `predict_next_techniques()` completely unchanged — it works on any DiGraph.

**Task 5 — Swap the LLM client in `backend/attribution_agent.py`**
Remove the `anthropic` import. Add `from dotenv import load_dotenv; load_dotenv()` at the
top (before any `os.getenv` calls). Implement `_build_client(provider)` that reads
`LLM_PROVIDER` from env and returns either a configured Gemini client, a Groq client, or
`("offline", None)` as fallback. Set module-level `_provider_tag, _client = _build_client(...)`.

Update `_generate_reasoning` to dispatch on `_provider_tag`:
- `"gemini"` → `_client.generate_content(prompt).text`
- `"groq"` → `_client.chat.completions.create(model="llama-3.1-8b-instant", ...)`
- anything else → return the existing offline template string

Wrap all API calls in `try/except Exception` — on any failure, log a warning with provider
name and exception type, return the offline template.

Update the module-level `GRAPH` variable to call `load_attack_graph()` instead of
`build_attack_graph()`.

**Key constraint:** `attribute_and_predict(entity_id, technique_sequence)` signature and
return dict shape must stay exactly as they are. `main.py` calls this function directly.

---

### Person C — Orchestrator + SQLite

**Branch:** `feat/orchestrator-sqlite`
**Files:** `backend/orchestrator.py`
**Spec tasks:** Task 6 (SQLite persistence)

**What to build:**

**Task 6 — Replace in-memory state with SQLite in `backend/orchestrator.py`**

Add SQLAlchemy ORM imports. Define a `Base = declarative_base()` and two ORM table models:

- `AuditLogEntry` → table `audit_log` with columns: `id` (TEXT PK), `ts` (TEXT), `entity`,
  `technique`, `action`, `label`, `blast_radius` (INT), `confidence` (REAL), `status`,
  `executed_at` (TEXT nullable), `resolved_at` (TEXT nullable)
- `EntityTechniqueEntry` → table `entity_technique_history` with columns: `id` (INT autoincrement PK),
  `entity_id` (TEXT, indexed), `technique` (TEXT), `observed_at` (TEXT)

Update `Orchestrator.__init__(self, db_path="data/sentinel.db")`:
- Validate the parent directory of `db_path` exists; raise `IOError` if not
- Create SQLAlchemy engine, call `Base.metadata.create_all(engine)`
- Load all `pending_approval` rows where `resolved_at IS NULL` from DB into `self.pending` dict

Update `handle_event` → write `AuditLogEntry` to DB; set `resolved_at = executed_at` for
auto-executed actions; wrap DB writes in `try/except` → `IOError` on failure.

Update `approve` → update the DB row's status and `resolved_at`; same error wrapping.

Update `get_audit_log` → query DB `ORDER BY ts DESC`, return list of plain dicts.

Update `get_pending` → return `list(self.pending.values())` (kept in-memory, seeded from DB at startup).

Add two new methods:
- `record_technique(entity_id, technique)` → insert a row into `entity_technique_history`; raise `IOError` on DB failure
- `get_technique_history(entity_id)` → query `entity_technique_history ORDER BY observed_at ASC` for that entity, return list of technique strings

**Key constraints:**
- `get_audit_log()` and `get_pending()` must return lists of plain dicts — same field
  names as before. The frontend and `main.py` both read these directly.
- Log DB write failures at `ERROR` level before raising `IOError`.

---

### Person D — main.py wiring, README, and smoke test

**Branch:** `feat/main-wiring`
**Files:** `backend/main.py`, `README.md`, `frontend/src/` (smoke test checks only)
**Spec tasks:** Task 7 (main.py), Task 9 (README), Task 10 (smoke test)

**What to build:**

**Task 9 — Update README.md first (you can do this while A/B/C are implementing)**
Add a "Data Provenance" section documenting: CICIDS2017/2018 (network-flow training,
download link, set `CICIDS_PATH`), CERT Insider Threat (user-behavior training, download
link, set `CERT_PATH`), `data_generator.py` (demo stream only — simulated, not real
infrastructure traffic), IBM 2023 MTTD/MTTR baseline citation with URL. Also update the
"Known Simplifications" section to remove items that are now fixed by this hardening pass.

**Task 7 — Rewrite startup and wire all modules in `backend/main.py`**
This task must come after A, B, and C are done. Here's every change:

- Add `import logging, os`, `from fastapi import HTTPException`, `from datetime import datetime`
- Add `logger = logging.getLogger("sentinel")` at module level
- Add module-level flags: `data_warning = False`, `mitre_status = "ok"`
- Add accumulators: `_mttd_samples: list[float] = []`, `_mttr_samples: list[float] = []`

Update `startup()`:
- Remove `generate_baseline_stream` as the primary path
- Try `engine.fit_network_flow(load_cicids(os.getenv("CICIDS_PATH")))` if env var set; catch `ValueError` → set `data_warning = True`
- Try `engine.fit_user_behavior(load_cert(os.getenv("CERT_PATH")))` if env var set; catch `ValueError` → set `data_warning = True`
- If neither specialist model fitted → fallback to `generate_baseline_stream(n=1500)` + `engine.fit_baseline(...)`
- Call `load_attack_graph()` from `mitre_data`; on any exception → set `mitre_status = "fallback"`

Update `stream_tick()`:
- Stamp `ingested_at = datetime.utcnow().isoformat()` onto every event before scoring
- Wrap `engine.score_events(batch)` in `try/except RuntimeError` → `HTTPException(503, "Baseline model not yet fitted")`
- Stamp `detected_at = datetime.utcnow().isoformat()` onto flagged events after scoring
- Accumulate `_mttd_samples` from `(detected_at - ingested_at)` seconds for flagged events
- Replace `entity_technique_history[...].append(...)` with `orchestrator.record_technique(...)`
- Replace `entity_technique_history[...]` reads with `orchestrator.get_technique_history(...)`
- Catch `IOError` from `orchestrator.handle_event` → `HTTPException(500, "Persistence layer unavailable")`

Update `resolve_action(action_id, approve)`:
- Validate `action_id` is a valid UUID; raise `HTTPException(422)` if not
- If `orchestrator.approve()` returns `{"error": ...}` → `HTTPException(404, "action not found or already resolved")`
- On `IOError` → `HTTPException(500, ...)`
- Accumulate `_mttr_samples` on success

Update `mttd_comparison()`:
- Return `platform_mttd_seconds = mean(_mttd_samples)` if len ≥ 2, else `None`
- Return `platform_mttr_seconds = mean(_mttr_samples)` if len ≥ 1, else `None`
- Set `baseline_soc_mttd_hours = 4896` (IBM 2023: 204 days), `baseline_soc_mttr_hours = 1752` (73 days)
- Add `baseline_source` field: `"IBM Cost of a Data Breach Report 2023 (Ponemon Institute): global mean time to identify = 204 days, contain = 73 days. https://www.ibm.com/reports/data-breach"`

Update `health()` → add `data_warning` and `mitre_status` fields.

Remove module-level `entity_technique_history` dict entirely.

**Task 10 — Run the smoke test (tasks.md Task 10)**
After everything is merged to main, run through the smoke test checklist in `tasks.md Task 10`.
Also verify: `AuditLog.tsx` handles newest-first ordering from SQLite (should be fine, confirm it).
The new `baseline_source` field in `/metrics/mttd-comparison` is additive — frontend ignores
unknown fields, so no frontend change needed unless you want to display the citation.

**Key constraint:** Do not change any endpoint path or remove any existing response field.
The frontend polls these endpoints and is hardcoded to their shapes.

---

## Coordination between A, B, C, D

The tasks have dependencies — build in this order:

```
Wave 1:  Everyone: git pull, read design.md and tasks.md
Wave 2:  A builds loader.py + AnomalyEngine new methods (Tasks 2, 3)
         B builds MITRELoader + LLM dispatcher (Tasks 4, 5)
         C builds Orchestrator SQLite (Task 6)
         D updates README (Task 9) — can be done in parallel
Wave 3:  D wires main.py after A, B, C open PRs (Task 7)
Wave 4:  D runs smoke test (Task 10) after merge
```

The spec in `.kiro/specs/sentinel-hardening/tasks.md` has a one-liner verify command
at the end of each task so you can confirm your piece works before passing it to D.

---

## Known limitations

- **CICIDS is ~8 GB.** Download it early, don't leave it for the day before the demo.
  Store one copy somewhere the team can all access (USB, shared drive).
- **STIX cache:** First server startup fetches ~10 MB from GitHub. If demoing offline,
  run the server once with internet first so the cache exists at
  `backend/data/mitre_cache/enterprise_attack.pkl`.
- **Free LLM rate limits:** Gemini: 15 req/min. Groq: 30 req/min. The demo polls every
  4 seconds — well under the limit. A judge hammering the endpoint will fall back to the
  offline template automatically.
- **Each person has their own local `sentinel.db`.** No shared DB. Auto-created on startup.
- **If neither CICIDS nor CERT is loaded**, the server falls back to synthetic training
  automatically — `GET /health` shows `"data_warning": true` so you know which mode you're in.

---

## Before you push or pull

- `git pull origin main` before every session — multiple people are editing.
- Work on your feature branch. Never push directly to main.
- **Never commit `.env`** — API keys live there. Double check with `git status`.
- **Never commit CSV datasets or `sentinel.db`** — git-ignored. Each person has their own copy.
- **Never commit `data/mitre_cache/*.pkl`** — git-ignored.
- `.env.example` IS safe to commit. Keep it updated.
- For exact method signatures and return shapes → read `.kiro/specs/sentinel-hardening/design.md`.
  It has Python stubs for every interface you'll be implementing.
