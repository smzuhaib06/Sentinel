# Requirements Document

## Introduction

This document captures the hardening requirements for Sentinel, an AI Cyber Resilience platform
built as a hackathon prototype. The six hardening tasks below transition the prototype from
illustrative placeholders to production-credible backend correctness: replacing synthetic training
data with two real public datasets, loading the full MITRE ATT&CK Enterprise graph, computing real
MTTD/MTTR from measured timestamps, swapping the LLM provider to a free-tier API, persisting state
to SQLite, and adding proper error handling across all endpoints. No new features are added, no
frontend files are changed, and the API contract (paths and request/response shapes) of every
existing endpoint remains stable.

## Glossary

- **Sentinel**: The AI Cyber Resilience platform being hardened.
- **AnomalyEngine**: The `AnomalyEngine` class in `anomaly_engine.py` that trains and scores events.
- **AttributionAgent**: The module `attribution_agent.py` responsible for LLM-assisted ATT&CK attribution.
- **Orchestrator**: The `Orchestrator` class in `orchestrator.py` that manages playbooks and the audit trail.
- **DataLoader**: New module(s) in `data/` that load and preprocess the CICIDS and CERT datasets.
- **DemoStreamGenerator**: The clearly-labeled live-stream generator in `data_generator.py` used only for demo playback.
- **MITRELoader**: New or updated logic in `mitre_data.py` that fetches, parses, and caches the MITRE ATT&CK Enterprise STIX bundle.
- **MetricsRecorder**: New logic inside `main.py` and `orchestrator.py` that records real event timestamps for MTTD/MTTR computation.
- **CICIDS2017/2018**: The Canadian Institute for Cybersecurity Intrusion Detection Evaluation Dataset (network-flow level features).
- **CERT Insider Threat**: The Carnegie Mellon CERT Insider Threat Dataset (user/entity-level behavioral features).
- **STIX Bundle**: The MITRE ATT&CK Enterprise STIX 2.x JSON bundle published at `https://github.com/mitre/cti`.
- **MTTD**: Mean Time To Detect — measured from when an event enters the pipeline to when it is flagged by the AnomalyEngine.
- **MTTR**: Mean Time To Respond — measured from when an event is flagged to when the Orchestrator records a resolution timestamp.
- **LLM_PROVIDER**: Environment variable controlling which LLM backend the AttributionAgent uses (`gemini` or `groq`).
- **Network-Flow Signal**: Anomaly score derived from CICIDS feature columns (bytes, packets, protocol, port, duration, flags).
- **User-Behavior Signal**: Anomaly score derived from CERT feature columns (login hour, session duration, device count, file access count, off-hours indicator).
- **Entity Risk Score**: The combined anomaly score exposed to the rest of the pipeline, fusing the Network-Flow Signal and User-Behavior Signal.

---

## Requirements

### Requirement 1: Real Training Data — Network-Flow Features (CICIDS)

**User Story:** As a judge evaluating the platform, I want the anomaly engine to be trained on a
real network-flow dataset, so that the detection signal is grounded in observed attack behaviour
rather than synthetic randomness.

#### Acceptance Criteria

1. THE DataLoader SHALL provide a `load_cicids(path: str) -> pd.DataFrame` function that reads
   CICIDS2017/2018 CSV files from the given path (either a single file or a directory of CSV
   files) and returns a DataFrame with NaN and infinite-value rows dropped.
2. WHEN the CICIDS CSV contains columns not present in the agreed feature set, THE DataLoader
   SHALL drop those columns silently and emit a warning message indicating the names of the
   dropped columns via the standard Python logging interface.
3. IF the CICIDS CSV is missing a required numeric column, THE DataLoader SHALL raise a
   `ValueError` with a message naming the missing column.
4. THE DataLoader SHALL normalize the CICIDS feature set by selecting exactly these 15 columns
   (casting numeric ones to float64 and dropping any remaining null rows):
   `duration_s`, `protocol`, `src_port`, `dst_port`, `total_fwd_packets`,
   `total_bwd_packets`, `total_bytes_fwd`, `total_bytes_bwd`, `fwd_pkt_len_mean`,
   `bwd_pkt_len_mean`, `flow_bytes_per_s`, `flow_pkts_per_s`, `fin_flag_count`,
   `syn_flag_count`, `rst_flag_count`, `label`.
5. THE AnomalyEngine SHALL expose a `fit_network_flow(df: pd.DataFrame) -> None` method that
   trains an IsolationForest on the 15 numeric CICIDS columns (excluding `label`), producing the
   Network-Flow Signal. Calling `fit_network_flow` a second time SHALL replace the existing model.
6. THE AnomalyEngine SHALL expose a `score_network_flow(df: pd.DataFrame) -> np.ndarray` method
   that returns a normalized score array where every element is in the range [0.0, 1.0] inclusive,
   with one score per input row, produced by linearly scaling the IsolationForest
   `decision_function` output.
7. IF `score_network_flow` is called before `fit_network_flow` has been called, THE AnomalyEngine
   SHALL raise a `RuntimeError`.
8. WHEN `score_network_flow` is called twice on the same DataFrame with no intervening
   `fit_network_flow` call, THE AnomalyEngine SHALL return identical score arrays both times
   (idempotency).

### Requirement 2: Real Training Data — User-Behavior Features (CERT)

**User Story:** As a judge evaluating the platform, I want the anomaly engine to be trained on real
user-behavior data, so that insider-threat signals reflect documented human behavioural patterns
rather than invented values.

#### Acceptance Criteria

1. THE DataLoader SHALL provide a `load_cert(path: str) -> pd.DataFrame` function that reads
   CERT Insider Threat CSV files from the given path and returns a DataFrame with null rows removed
   and numeric columns cast to float64.
2. WHEN the CERT CSV contains columns not present in the agreed feature set, THE DataLoader
   SHALL drop those columns silently and emit a warning message indicating the names of the
   dropped columns via the standard Python logging interface.
3. IF the CERT CSV is missing a required column, THE DataLoader SHALL raise a `ValueError`
   with a message naming the missing column. Processing of that CSV SHALL halt immediately
   without returning a partial DataFrame.
4. THE DataLoader SHALL normalize the CERT feature set by selecting exactly these 8 columns
   (casting numeric ones to float64 and discarding null rows):
   `login_hour`, `session_duration_min`, `distinct_devices`, `file_access_count`,
   `off_hours_login`, `removable_media_use`, `email_recipients_count`, `label`.
5. THE AnomalyEngine SHALL expose a `fit_user_behavior(df: pd.DataFrame) -> None` method that
   trains an IsolationForest on the 7 numeric CERT columns (excluding `label`), producing the
   User-Behavior Signal. Calling `fit_user_behavior` a second time SHALL replace the existing model.
6. IF `score_user_behavior` is called before `fit_user_behavior` has been called, THE AnomalyEngine
   SHALL raise a `RuntimeError`.
7. THE AnomalyEngine SHALL expose a `score_user_behavior(df: pd.DataFrame) -> np.ndarray` method
   that returns a normalized score array where every element is in the range [0.0, 1.0] inclusive,
   with one score per input row, produced by linearly scaling the IsolationForest
   `decision_function` output.
8. WHEN `score_user_behavior` is called with a DataFrame that satisfies the CERT column contract,
   THE AnomalyEngine SHALL return scores in [0.0, 1.0] for each row (round-trip correctness).
9. IF `fit_user_behavior` is called with an empty DataFrame, THE AnomalyEngine SHALL raise a
   `ValueError` with a message indicating that at least one row is required.

### Requirement 3: Dual-Signal Fusion and Entity Risk Score

**User Story:** As a security engineer, I want the platform to correlate weak signals from both
network-flow and user-behavior data into a single entity risk score, so that low-and-slow attacks
that evade single-model detection are still surfaced — consistent with the brief's requirement to
"correlate weak signals across heterogeneous IT and OT environments."

#### Acceptance Criteria

1. THE AnomalyEngine SHALL expose a `compute_entity_risk(network_score: float | None, user_score: float | None) -> float`
   method that returns a weighted combination of the two signals as a value in [0, 1], using the
   formula `(network_weight * network_score + user_weight * user_score)` where the weights sum to
   1.0 ± 1e-9.
2. THE AnomalyEngine SHALL use a default weight of 0.5 for each signal and allow the weights to
   be configured at construction time via `network_weight` and `user_weight` parameters.
3. WHEN only one signal is available (the other is `None`), THE AnomalyEngine SHALL return the
   available signal's score unchanged.
4. IF both `network_score` and `user_score` are `None`, THE `compute_entity_risk` method SHALL
   raise a `ValueError`.
5. THE `score_events` method SHALL use `compute_entity_risk` to set the `anomaly_score` field on
   each returned event, and each event SHALL include at minimum the fields `anomaly_score`,
   `flagged`, `top_features`, and all original event fields, preserving the existing output
   contract. The `network_score` for an event SHALL be derived from `score_network_flow` if the
   network-flow model is fitted, otherwise `None`; `user_score` SHALL be derived from
   `score_user_behavior` if the user-behavior model is fitted, otherwise `None`.
6. THE README SHALL document which features come from CICIDS (network-flow), which come from CERT
   (user-behavior), that baseline training uses these two datasets as synthetic proxies for
   real network and user telemetry, and that live events during a demo are generated by
   `data_generator.py` as simulated traffic (since no live production network is accessible).

### Requirement 4: Demo Stream Generator Isolation

**User Story:** As a developer running a live demo, I want a clearly-labeled synthetic stream
generator that is separate from the real training data paths, so that demo playback never
contaminates model training data.

#### Acceptance Criteria

1. THE DemoStreamGenerator SHALL reside in `data_generator.py`, and `generate_live_batch` SHALL
   be the only function in that module called by the `POST /stream/tick` handler.
2. THE DemoStreamGenerator SHALL be documented with a module-level docstring stating it produces
   simulated live telemetry for demo purposes only and MUST NOT be used to train the AnomalyEngine.
3. THE DataLoader functions (`load_cicids` AND `load_cert`) SHALL NOT be called from inside
   `data_generator.py` — training data paths and demo stream paths SHALL be kept strictly
   separate.
4. WHEN `fit_baseline` is called during startup, THE `startup` handler in `main.py` SHALL load
   training data via the DataLoader as the primary path. IF the DataLoader raises a `ValueError`,
   THE `startup` handler SHALL fall back to `generate_baseline_stream` (consistent with
   Requirement 9, Criterion 3) and set the `data_warning` flag accordingly.

### Requirement 5: Full MITRE ATT&CK Enterprise Graph

**User Story:** As a judge assessing coverage, I want the platform to use the full MITRE ATT&CK
Enterprise technique set rather than a hand-picked 7-technique subset, so that attribution is
credible across any observed attack pattern.

#### Acceptance Criteria

1. THE MITRELoader SHALL provide a `load_attack_graph() -> nx.DiGraph` function that, on first
   call when no valid cache exists, fetches the MITRE ATT&CK Enterprise STIX bundle from
   `https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json`
   with a 30-second HTTP timeout, parses all `attack-pattern` STIX objects into a `nx.DiGraph`
   where each node is a technique or sub-technique and directed edges represent tactic kill-chain
   ordering between techniques within the same tactic sequence.
2. THE MITRELoader SHALL cache the parsed graph as a local file at
   `data/mitre_cache/enterprise_attack.pkl` so that subsequent restarts do not re-fetch the bundle.
3. WHEN the cache file exists and is less than 7 days old, THE MITRELoader SHALL load the graph
   from cache without making an HTTP request.
4. WHEN the cache file is absent or older than 7 days, THE MITRELoader SHALL re-fetch the bundle,
   re-parse it, and overwrite the cache.
5. WHEN the network is unavailable and no cache exists, THE MITRELoader SHALL fall back to the
   hard-coded 7-technique graph already in `mitre_data.py` and log a warning indicating that the
   fallback graph is in use. WHEN the network is unavailable but a stale cache exists, THE
   MITRELoader SHALL prefer the stale cache over the hard-coded fallback and log a warning
   indicating that a stale cache is being used.
6. EACH node in the loaded graph SHALL carry at minimum the attributes `name`, `tactic`, and
   `external_id` (the T-number string, e.g. `"T1059"`).
7. EACH node that represents a sub-technique SHALL carry a `parent_id` attribute set to the
   parent technique's `external_id` string derived by taking the portion of the sub-technique ID
   before the dot (e.g. for `T1059.001`, `parent_id = "T1059"`).
8. THE `predict_next_techniques` function SHALL operate unchanged against the full graph, requiring
   no caller-side modifications.
9. WHEN the STIX bundle is successfully loaded, THE MITRELoader SHALL include every
   `attack-pattern` STIX object from the bundle as a node in the returned graph, such that the
   node count equals the count of `attack-pattern` objects in the bundle.
10. WHEN the cached pickle file exists but cannot be deserialized (e.g. corrupted), THE MITRELoader
    SHALL log a warning, delete the corrupt file, and re-fetch the bundle as if no cache existed.

### Requirement 6: Real, Measured MTTD and MTTR

**User Story:** As a judge evaluating operational effectiveness, I want the platform to report
MTTD and MTTR computed from real pipeline timestamps, so that the metrics reflect actual system
performance rather than placeholder values.

#### Acceptance Criteria

1. THE MetricsRecorder SHALL attach an `ingested_at` ISO-8601 timestamp to each event at the
   moment it enters the `POST /stream/tick` handler, before scoring.
2. WHEN an event is flagged by the AnomalyEngine, THE MetricsRecorder SHALL record a
   `detected_at` ISO-8601 timestamp on that event immediately after scoring completes.
3. WHEN an orchestrator action for a flagged event transitions to status `auto_executed`,
   THE Orchestrator SHALL set `resolved_at` equal to `executed_at` on the corresponding
   audit-log entry. WHEN the action transitions to `approved` or `denied` via a human decision,
   THE Orchestrator SHALL set `resolved_at` to the timestamp at which the human decision is
   recorded.
4. THE `/metrics/mttd-comparison` endpoint SHALL compute `platform_mttd_seconds` as the mean of
   `(detected_at − ingested_at)` in seconds across all flagged events recorded since the last
   server restart.
5. THE `/metrics/mttd-comparison` endpoint SHALL compute `platform_mttr_seconds` as the mean of
   `(resolved_at − detected_at)` in seconds across all resolved events recorded since the last
   server restart.
6. WHEN fewer than 2 flagged events have been recorded, THE `/metrics/mttd-comparison` endpoint
   SHALL return `null` for `platform_mttd_seconds`. WHEN fewer than 1 resolved event has been
   recorded, THE endpoint SHALL return `null` for `platform_mttr_seconds`.
7. THE `/metrics/mttd-comparison` endpoint SHALL include `baseline_soc_mttd_hours` set to 4896
   (204 days × 24 hours), `baseline_soc_mttr_hours` set to 1752 (73 days × 24 hours), and a
   `baseline_source` field set to
   `"IBM Cost of a Data Breach Report 2023 (Ponemon Institute): global mean time to identify a breach = 204 days; mean time to contain = 73 days. https://www.ibm.com/reports/data-breach"`.
8. THE `/metrics/mttd-comparison` endpoint response SHALL include all of: `baseline_soc_mttd_hours`
   (number, 4896), `platform_mttd_seconds` (number or null), `baseline_soc_mttr_hours` (number,
   1752), `platform_mttr_seconds` (number or null), `note` (string describing that baseline
   figures are IBM/Ponemon industry-reported averages and platform figures are measured from live
   runs), and `baseline_source` (string). No existing field SHALL be removed or renamed.

### Requirement 7: Provider-Agnostic LLM Client

**User Story:** As a developer running the demo without paid API access, I want to select a
free-tier LLM provider via an environment variable, so that the attribution agent produces real
LLM reasoning without requiring an Anthropic subscription.

#### Acceptance Criteria

1. THE AttributionAgent SHALL read the `LLM_PROVIDER` environment variable at module load time.
   IF `LLM_PROVIDER` is unset or empty, THE AttributionAgent SHALL use the existing offline
   template fallback.
2. WHEN `LLM_PROVIDER=gemini`, THE AttributionAgent SHALL use the `google-generativeai` SDK with
   model `gemini-1.5-flash` and SHALL read the API key from the `GEMINI_API_KEY` environment variable.
3. WHEN `LLM_PROVIDER=groq`, THE AttributionAgent SHALL use the `groq` SDK with model
   `llama-3.1-8b-instant` and SHALL read the API key from the `GROQ_API_KEY` environment variable.
4. THE AttributionAgent SHALL load environment variables via `python-dotenv` from a `.env` file
   at the project root. IF no `.env` file exists, THE module SHALL continue without error, using
   values already present in the process environment.
5. THE function signature of `attribute_and_predict(entity_id: str, technique_sequence: list[str]) -> dict`
   SHALL remain unchanged — `main.py` SHALL require no modification to support the new providers.
6. WHEN the selected LLM API call raises any exception (including network errors, timeouts,
   authentication failures, and quota errors), THE AttributionAgent SHALL catch the exception,
   log a warning including the provider name and exception type, and return an attribution result
   using the offline template fallback without raising an unhandled exception.
7. WHEN `LLM_PROVIDER` is set to an unrecognized value, THE AttributionAgent SHALL log a warning
   that includes the unrecognized value and the list of accepted values, and fall back to the
   offline template.
8. WHEN a recognized `LLM_PROVIDER` is configured but the corresponding SDK is not installed,
   the API key environment variable is absent, or the API key is an empty string, THE
   AttributionAgent SHALL log a warning identifying the expected provider and the reason for
   falling back, and SHALL use the offline template fallback.

### Requirement 8: Durable Persistence via SQLite

**User Story:** As a judge assessing auditability, I want the audit trail and entity technique
history to survive a server restart, so that the platform satisfies the "full auditability of
every automated action" evaluation criterion.

#### Acceptance Criteria

1. WHEN an orchestrator action is recorded, THE Orchestrator SHALL persist that audit-log entry
   to a SQLite database file using SQLAlchemy ORM models, replacing the current in-memory
   `audit_log` list.
2. WHEN entity technique history is updated for an entity, THE system SHALL persist the updated
   history to the same SQLite database file, replacing the current in-memory
   `entity_technique_history` dict in `main.py`.
3. WHEN the server restarts, THE Orchestrator SHALL reload all existing audit-log entries and
   entity technique history from the SQLite database, so that history accumulated before the
   restart is available to all subsequent requests.
4. THE `get_audit_log()` method SHALL return all persisted entries sorted by `ts` descending
   (most recent first), maintaining the same list-of-dicts response shape expected by the
   existing `/orchestrator/audit-log` endpoint.
5. THE `get_pending()` method SHALL return only entries whose status is `pending_approval` and
   whose `resolved_at` field is NULL, maintaining the same list-of-dicts response shape expected
   by the existing `/orchestrator/pending` endpoint.
6. IF a database write fails, THE Orchestrator SHALL log the error at ERROR level and raise an
   `IOError` so the caller can return an appropriate HTTP error response.
7. THE SQLite database file path SHALL be configurable via a `DB_PATH` environment variable,
   defaulting to `data/sentinel.db`.
8. IF `DB_PATH` is set to a path whose parent directory does not exist, THE system SHALL log an
   error at startup and raise an `IOError` before accepting any requests.

### Requirement 9: Structured Error Handling Across All Endpoints

**User Story:** As an API consumer, I want all backend endpoints to return meaningful HTTP error
codes and structured error bodies for foreseeable failure modes, so that the frontend and test
clients can surface problems clearly rather than receiving silent failures or server crashes.

#### Acceptance Criteria

1. WHEN a request body fails Pydantic validation, THE FastAPI app SHALL return HTTP 422 with the
   standard Pydantic error detail (this is FastAPI's default behavior and SHALL NOT be suppressed).
2. WHEN `score_events` is called before `fit_baseline` has completed, THE `/stream/tick` handler
   SHALL return HTTP 503 with a response body containing a `detail` field indicating the model
   is not yet ready.
3. WHEN the DataLoader raises a `ValueError` due to a missing column, THE startup handler SHALL
   log the error and fall back to `generate_baseline_stream` for the baseline rather than
   crashing the server.
4. WHEN the DataLoader falls back to `generate_baseline_stream` at startup, THE `/health`
   endpoint SHALL return a response containing `"data_warning": true`.
5. WHEN the MITRELoader fails to fetch the STIX bundle AND no cache exists, THE startup handler
   SHALL log the error and continue with the hard-coded fallback graph; THE `/health` endpoint
   SHALL return a response containing `"mitre_status": "fallback"`.
6. WHEN the LLM API call raises an exception, THE `/stream/tick` handler SHALL not propagate the
   exception to the caller; instead, THE attribution result SHALL use the offline template fallback
   (per Requirement 7, Criterion 6).
7. WHEN a request to `/orchestrator/decision/{action_id}` references an action ID that does not
   exist or has already been resolved, THE handler SHALL return HTTP 404 with a response body
   containing a `detail` field indicating the action was not found or already resolved.
8. WHEN the SQLite database is unavailable during a write operation, THE `/stream/tick` handler
   SHALL return HTTP 500 with a response body containing a `detail` field indicating the
   persistence layer is unavailable.
9. THE FastAPI app SHALL configure a Python `logging` logger named `sentinel`, and all error
   conditions described in this requirement SHALL log at `ERROR` level with a message describing
   the failing operation and the exception type.
10. WHEN the `/orchestrator/decision/{action_id}` endpoint receives an `action_id` that is not a
    valid UUID string, THE handler SHALL return HTTP 422.
