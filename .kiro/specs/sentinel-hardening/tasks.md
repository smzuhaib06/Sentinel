# Implementation Plan: Sentinel Hardening

## Overview

Six hardening tracks implemented in dependency order. Each task is self-contained and verifiable
before the next begins. No frontend files are touched. API contract is stable throughout.

## Tasks

- [ ] 1. Bootstrap: project structure, dependencies, and sentinel logger
  - Create `backend/data/` directory with a `.gitkeep` placeholder
  - Create `backend/data/mitre_cache/` directory with a `.gitkeep` placeholder
  - Add to `backend/.gitignore`: `data/*.csv`, `data/*.db`, `data/mitre_cache/*.pkl`
  - Add to `backend/requirements.txt`: `google-generativeai==0.7.2`, `groq==0.9.0`, `requests==2.32.3`, `hypothesis==6.112.2`
  - Remove `anthropic==0.34.2` from `backend/requirements.txt`
  - Add a `.env.example` file at project root documenting `LLM_PROVIDER`, `GEMINI_API_KEY`, `GROQ_API_KEY`, `CICIDS_PATH`, `CERT_PATH`, `DB_PATH`
  - **Verify**: `pip install -r requirements.txt` completes without errors
  - **Requirements**: 7.4, 8.7, 9.9

- [ ] 2. DataLoader — `backend/data/loader.py`
  - Create `backend/data/loader.py` with module-level `logging.getLogger("sentinel")` logger
  - Implement `CICIDS_COLUMNS` constant (15 columns including `label` as defined in design.md)
  - Implement `CERT_COLUMNS` constant (8 columns including `label` as defined in design.md)
  - Implement `load_cicids(path: str) -> pd.DataFrame`:
    - Accept a path to a single CSV file or a directory of CSV files (concatenate if directory)
    - Drop rows with NaN or infinite values
    - Log a WARNING naming any columns present in the CSV but not in `CICIDS_COLUMNS`
    - Raise `ValueError` naming the first missing required column if any `CICIDS_COLUMNS` are absent
    - Cast all numeric columns to float64; retain `label` as string
    - Return a DataFrame with exactly the 15 `CICIDS_COLUMNS`
  - Implement `load_cert(path: str) -> pd.DataFrame`:
    - Drop null rows; cast numeric columns to float64
    - Log a WARNING naming any columns present in the CSV but not in `CERT_COLUMNS`
    - Raise `ValueError` naming the missing column immediately on any missing required column
    - Return a DataFrame with exactly the 8 `CERT_COLUMNS`
  - **Verify**: `python -c "from data.loader import load_cicids, load_cert; print('ok')"` from `backend/` succeeds
  - **Requirements**: 1.1–1.4, 2.1–2.4

- [ ] 3. AnomalyEngine — dual-signal models and fusion
  - Add `network_weight: float = 0.5` and `user_weight: float = 0.5` parameters to `AnomalyEngine.__init__`
  - Add `_nf_model: IsolationForest | None = None` and `_ub_model: IsolationForest | None = None` instance attributes
  - Add `_nf_fitted: bool = False` and `_ub_fitted: bool = False` instance flags
  - Implement `fit_network_flow(self, df: pd.DataFrame) -> None`:
    - Train a new `IsolationForest(n_estimators=200, contamination=0.03, random_state=42)` on the 14 numeric CICIDS columns (all except `label`)
    - Set `_nf_fitted = True`; calling a second time replaces the existing model
  - Implement `score_network_flow(self, df: pd.DataFrame) -> np.ndarray`:
    - Raise `RuntimeError` if `_nf_fitted` is False
    - Return a float64 array of length `len(df)` with every element in [0.0, 1.0], produced by linearly scaling `_nf_model.decision_function` output
  - Implement `fit_user_behavior(self, df: pd.DataFrame) -> None`:
    - Raise `ValueError` if `df` is empty
    - Train a new `IsolationForest` on the 7 numeric CERT columns (all except `label`)
    - Set `_ub_fitted = True`
  - Implement `score_user_behavior(self, df: pd.DataFrame) -> np.ndarray`:
    - Raise `RuntimeError` if `_ub_fitted` is False
    - Return a float64 array of length `len(df)` with every element in [0.0, 1.0]
  - Implement `compute_entity_risk(self, network_score: float | None, user_score: float | None) -> float`:
    - Raise `ValueError` if both are None
    - Return the non-None score unchanged when only one is provided
    - Return `network_weight * network_score + user_weight * user_score` otherwise
  - Update `score_events` to derive `network_score` via `score_network_flow` (if `_nf_fitted`) and `user_score` via `score_user_behavior` (if `_ub_fitted`), then call `compute_entity_risk`; fall back to legacy single-model path if neither specialist model is fitted
  - **Verify**: `python -c "from anomaly_engine import AnomalyEngine; e = AnomalyEngine(); print(e.fitted)"` prints `False` without error
  - **Requirements**: 1.5–1.8, 2.5–2.9, 3.1–3.5

- [ ] 4. MITRELoader — full STIX graph with cache
  - Add `import pickle, requests, logging` and `from pathlib import Path` to `mitre_data.py`
  - Define `CACHE_PATH = Path("data/mitre_cache/enterprise_attack.pkl")`, `STIX_URL`, `CACHE_TTL_DAYS = 7`
  - Keep the existing `TECHNIQUES` dict and `PROGRESSION_EDGES` list as the hard-coded fallback
  - Keep `predict_next_techniques` unchanged
  - Rename `build_attack_graph` to `_build_fallback_graph` (private; used only as fallback)
  - Implement `load_attack_graph() -> nx.DiGraph`:
    - If `CACHE_PATH` exists and `mtime < 7 days`: `pickle.load`, return graph
    - If `CACHE_PATH` exists but `mtime >= 7 days`: attempt fetch; on failure load stale cache with WARNING
    - If `CACHE_PATH` absent: attempt fetch; on failure call `_build_fallback_graph` with WARNING
    - If `pickle.load` raises any exception: log WARNING, delete file, re-fetch (then fallback if fetch fails)
    - Fetch: `requests.get(STIX_URL, timeout=30)`, parse JSON
    - Parse: iterate `objects`, filter `type == "attack-pattern"`, extract `external_references[0].external_id` (T-number), `kill_chain_phases[0].phase_name` (tactic), `name`
    - Set `parent_id` on sub-technique nodes (T-number contains a dot)
    - Add directed edges between techniques sharing a tactic based on kill-chain phase ordering
    - Save parsed graph to `CACHE_PATH` via `pickle.dump`; create parent dirs if needed
  - Update all callers of `build_attack_graph()` in `attribution_agent.py` to call `load_attack_graph()`
  - **Verify**: `python -c "from mitre_data import load_attack_graph; g = load_attack_graph(); print(len(g.nodes), 'nodes')"` prints a node count (either full STIX count or 7 for offline)
  - **Requirements**: 5.1–5.10

- [ ] 5. AttributionAgent — provider-agnostic LLM dispatcher
  - Add `from dotenv import load_dotenv; load_dotenv()` at the top of `attribution_agent.py` (before any `os.getenv` calls)
  - Remove the `anthropic` import and `_client` initialization
  - Implement `_build_client(provider: str) -> tuple[str, object | None]`:
    - `provider == "gemini"`: attempt `import google.generativeai as genai`, read `GEMINI_API_KEY`; if SDK missing or key empty/absent, log WARNING and return `("offline", None)`; otherwise configure and return `("gemini", genai.GenerativeModel("gemini-1.5-flash"))`
    - `provider == "groq"`: attempt `import groq`, read `GROQ_API_KEY`; same fallback pattern; return `("groq", groq.Groq(api_key=key))`
    - unrecognized value: log WARNING including the bad value and accepted list; return `("offline", None)`
    - empty string: return `("offline", None)` silently
  - Set module-level `_provider_tag, _client = _build_client(os.getenv("LLM_PROVIDER", "").strip().lower())`
  - Update `_generate_reasoning` to dispatch on `_provider_tag`:
    - `"gemini"`: call `_client.generate_content(prompt).text`; wrap in `try/except Exception` — on any exception log WARNING with provider name and exception type, return offline template
    - `"groq"`: call `_client.chat.completions.create(model="llama-3.1-8b-instant", messages=[...], max_tokens=200)`; same fallback pattern
    - `"offline"` / anything else: return the existing offline template string unchanged
  - Update the module-level `GRAPH` variable to use `load_attack_graph()` instead of `build_attack_graph()`
  - Do NOT change `attribute_and_predict`'s function signature or return shape
  - **Verify**: `LLM_PROVIDER="" python -c "from attribution_agent import attribute_and_predict; r = attribute_and_predict('u1', ['T1595']); print(r['campaign_hypothesis'][:40])"` prints the offline template text
  - **Requirements**: 7.1–7.8, 9.6

- [ ] 6. Orchestrator — SQLite persistence via SQLAlchemy
  - Add SQLAlchemy ORM imports to `orchestrator.py`
  - Define `Base = declarative_base()` and two ORM models:
    - `AuditLogEntry`: maps to `audit_log` table with columns from design.md schema (id, ts, entity, technique, action, label, blast_radius, confidence, status, executed_at, resolved_at)
    - `EntityTechniqueEntry`: maps to `entity_technique_history` table (id autoincrement, entity_id, technique, observed_at) with index on `entity_id`
  - Update `Orchestrator.__init__(self, db_path: str = "data/sentinel.db")`:
    - Validate parent directory exists; raise `IOError` with logged ERROR if not
    - Create SQLAlchemy engine (`create_engine(f"sqlite:///{db_path}")`)
    - Call `Base.metadata.create_all(engine)` to create tables on first run
    - Load existing `pending_approval` entries (where `resolved_at IS NULL`) from DB into `self.pending` dict on startup
  - Update `handle_event`: write new `AuditLogEntry` to DB; wrap DB write in `try/except` — on failure log ERROR and raise `IOError`; set `resolved_at = executed_at` for `auto_executed` actions
  - Update `approve`: pop from `self.pending`, update DB row status and set `resolved_at`; wrap in `try/except` → `IOError`
  - Update `get_audit_log`: query DB ordered by `ts DESC`, return list of dicts
  - Update `get_pending`: return `list(self.pending.values())`
  - Add `record_technique(self, entity_id: str, technique: str) -> None` that writes to `entity_technique_history` and raises `IOError` on DB failure
  - Add `get_technique_history(self, entity_id: str) -> list[str]` that queries `entity_technique_history` ordered by `observed_at ASC` for the given entity and returns a list of technique strings
  - **Verify**: `python -c "from orchestrator import Orchestrator; o = Orchestrator(db_path=':memory:'); print('ok')"` succeeds
  - **Requirements**: 8.1–8.8

- [ ] 7. `main.py` — wire up startup, timestamps, metrics, persistence, and error handling
  - Add `import logging, os` and configure `logger = logging.getLogger("sentinel")` at module level
  - Add module-level state flags: `data_warning: bool = False`, `mitre_status: str = "ok"`
  - Add module-level timestamp accumulators: `_mttd_samples: list[float] = []`, `_mttr_samples: list[float] = []`
  - Add `from fastapi import HTTPException` import
  - Update `startup()`:
    - Import `load_cicids, load_cert` from `data.loader`; read `CICIDS_PATH` and `CERT_PATH` from env
    - Try `engine.fit_network_flow(load_cicids(CICIDS_PATH))` if `CICIDS_PATH` is set; catch `ValueError` → set `data_warning = True`, log WARNING
    - Try `engine.fit_user_behavior(load_cert(CERT_PATH))` if `CERT_PATH` is set; catch `ValueError` → set `data_warning = True`, log WARNING
    - If neither specialist model was fitted: call `generate_baseline_stream(n=1500)` then `engine.fit_baseline(...)` as fallback
    - Import `load_attack_graph` from `mitre_data`; call it and store result; on any exception set `mitre_status = "fallback"`, log WARNING
    - Validate `DB_PATH` parent directory before constructing `Orchestrator`; raise `IOError` if missing
  - Remove module-level `entity_technique_history` dict; replace all reads/writes with `orchestrator.get_technique_history` / `orchestrator.record_technique`
  - Update `stream_tick()`:
    - Stamp `ingested_at = datetime.utcnow().isoformat()` onto every event before scoring
    - Wrap `engine.score_events(batch)` in `try/except RuntimeError` → raise `HTTPException(status_code=503, detail="Baseline model not yet fitted")`
    - After scoring, stamp `detected_at = datetime.utcnow().isoformat()` onto every flagged event
    - Accumulate `_mttd_samples` from `(detected_at - ingested_at)` in seconds for each flagged event
    - Call `orchestrator.record_technique` instead of mutating the removed dict
    - Catch `IOError` from `orchestrator.handle_event` → raise `HTTPException(status_code=500, detail="Persistence layer unavailable")`
  - Update `resolve_action(action_id, approve)`:
    - Validate `action_id` is a valid UUID string; raise `HTTPException(422)` if not
    - Call `orchestrator.approve(action_id, approve)`; if it returns `{"error": ...}` → raise `HTTPException(status_code=404, detail="action not found or already resolved")`
    - On `IOError` → raise `HTTPException(status_code=500, detail="Persistence layer unavailable")`
    - Accumulate `_mttr_samples` on successful resolution
  - Update `mttd_comparison()`:
    - Compute `platform_mttd_seconds` as mean of `_mttd_samples` if `len(_mttd_samples) >= 2`, else `None`
    - Compute `platform_mttr_seconds` as mean of `_mttr_samples` if `len(_mttr_samples) >= 1`, else `None`
    - Return all fields: `baseline_soc_mttd_hours=4896`, `platform_mttd_seconds`, `baseline_soc_mttr_hours=1752`, `platform_mttr_seconds`, `note`, `baseline_source` (IBM 2023 citation string)
  - Update `health()` to return `{"status": "ok", "baseline_fitted": engine.fitted, "data_warning": data_warning, "mitre_status": mitre_status}`
  - **Verify**: `uvicorn main:app --port 8001` starts without error and `GET /health` returns `200`
  - **Requirements**: 3.5, 4.1–4.4, 6.1–6.8, 8.2–8.3, 9.2–9.10

- [ ] 8. Update `data_generator.py` docstring
  - Replace the existing module-level docstring with one that explicitly states:
    - This module generates **simulated live telemetry for demo playback only**
    - It MUST NOT be used to train the AnomalyEngine
    - Real training data is loaded via `backend/data/loader.py`
  - No logic changes to any function
  - **Verify**: `python -c "import data_generator; print(data_generator.__doc__[:60])"` shows the updated docstring
  - **Requirements**: 4.1–4.3

- [ ] 9. Update README.md — data provenance section
  - Add a "Data Provenance" section to README.md documenting:
    - **Network-flow training data**: CICIDS2017/2018, features used, download instructions, set `CICIDS_PATH` env var
    - **User-behavior training data**: CERT Insider Threat dataset, features used, access instructions, set `CERT_PATH` env var
    - **Live demo stream**: `data_generator.py` produces simulated telemetry — not real infrastructure traffic; used for demo playback only
    - **MTTD/MTTR baseline**: IBM Cost of a Data Breach Report 2023 (Ponemon Institute), 204 days MTTI / 73 days MTTC, with URL `https://www.ibm.com/reports/data-breach`
    - **Rationale for two datasets**: cite the brief's "correlate weak signals across heterogeneous IT and OT environments" requirement
  - Update the "Known Simplifications" section to remove the outdated placeholder warnings now resolved by this hardening pass
  - **Verify**: README.md renders without broken markdown
  - **Requirements**: 3.6

- [ ] 10. End-to-end smoke test
  - Start the backend with `uvicorn main:app --port 8000` (no CICIDS/CERT paths set — fallback path)
  - Verify `GET /health` returns `{"status": "ok", "baseline_fitted": true, "data_warning": true, "mitre_status": ...}`
  - Call `POST /stream/tick` three times; verify each response contains `events` array with `anomaly_score`, `flagged`, `top_features` on every event
  - Verify `GET /metrics/mttd-comparison` returns all required fields including `baseline_source`
  - Verify `GET /orchestrator/audit-log` returns a list (may be empty on fresh start)
  - Restart the backend and verify `GET /orchestrator/audit-log` still returns the same entries (persistence test)
  - Set `LLM_PROVIDER=gemini` with an invalid key; verify the server still starts and `/stream/tick` returns results (LLM fallback test)
  - **Requirements**: all (smoke coverage)

## Task Dependency Graph

```json
{
  "waves": [
    { "wave": 1, "tasks": [1] },
    { "wave": 2, "tasks": [2, 4, 6, 8, 9] },
    { "wave": 3, "tasks": [3, 5] },
    { "wave": 4, "tasks": [7] },
    { "wave": 5, "tasks": [10] }
  ]
}
```

Tasks 2, 4, 6, 8, and 9 have no mutual dependencies and can be worked in parallel after task 1.
Task 7 (`main.py`) must follow tasks 2, 3, 4, 5, and 6.
Task 10 (smoke test) must follow task 7.

## Notes

- No frontend files are modified in any task.
- No existing endpoint path or response field is renamed or removed. The only additive field
  is `baseline_source` in `/metrics/mttd-comparison`.
- CICIDS and CERT dataset CSVs are not committed to the repository. Set `CICIDS_PATH` and
  `CERT_PATH` environment variables to point to local copies. If unset, the server falls back
  to `generate_baseline_stream()` automatically and sets `data_warning: true` in `/health`.
- The `data/sentinel.db` SQLite file is git-ignored. A fresh DB is created automatically on
  first startup.
- `requests` (for STIX fetch) and `google-generativeai` / `groq` (for LLM providers) are new
  runtime dependencies. `anthropic` is removed.
