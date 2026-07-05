# Design Document: Sentinel Hardening

## Overview

This design transitions the Sentinel AI Cyber Resilience prototype from a demo-grade codebase
to a production-credible backend. Six hardening tracks are addressed in parallel:

1. Replace synthetic IsolationForest training data with two real public datasets (CICIDS2017/2018
   for network-flow, CERT Insider Threat for user-behavior).
2. Fuse the two detection signals into a single entity risk score via a weighted average of two
   separate IsolationForest models.
3. Replace the hand-coded 7-technique ATT&CK graph with the full MITRE ATT&CK Enterprise STIX
   bundle, served with a local pickle cache.
4. Replace placeholder MTTD/MTTR figures with values computed from real pipeline timestamps
   (`ingested_at`, `detected_at`, `resolved_at`).
5. Replace the Anthropic-only LLM client with a provider-agnostic dispatcher supporting Gemini,
   Groq, and an offline template fallback.
6. Replace in-memory `audit_log`/`entity_technique_history` with SQLAlchemy ORM models backed
   by SQLite.

**API contract is preserved throughout**: every existing endpoint path and response-field name
remains unchanged. The only additive field is `baseline_source` in `/metrics/mttd-comparison`.

No frontend files are modified.


## Architecture

The overall architecture remains unchanged: a single FastAPI process wires together the anomaly
engine, attribution agent, orchestrator, and data loader. The key structural changes are:

- A new `backend/data/` directory holds CSV datasets (git-ignored for large files) and a
  `mitre_cache/` sub-directory for the STIX pickle.
- A new `backend/data/loader.py` module encapsulates all dataset I/O, keeping training-data
  paths strictly separate from the demo stream generator.
- `backend/data/sentinel.db` is the SQLite persistence file (path configurable via `DB_PATH`).

```mermaid
flowchart TD
    subgraph Startup["Startup Sequence"]
        DL[DataLoader] -->|load_cicids| FNF[fit_network_flow]
        DL -->|load_cert| FUB[fit_user_behavior]
        FNF & FUB -->|ValueError fallback| GB[generate_baseline_stream + fit_baseline]
        ML[MITRELoader] -->|STIX fetch/cache| AG[load_attack_graph]
        AG -->|network error fallback| FG[7-node fallback graph]
    end

    subgraph Tick["/stream/tick"]
        LB[generate_live_batch] --> SA[score_events]
        SA -->|compute_entity_risk| ER[entity_risk_score]
        ER --> AA[attribute_and_predict]
        AA -->|LLM dispatch| LLM{LLM_PROVIDER}
        LLM -->|gemini| GM[google-generativeai]
        LLM -->|groq| GR[groq SDK]
        LLM -->|unset/error| OT[offline template]
        ER --> ORC[Orchestrator.handle_event]
        ORC --> DB[(SQLite via SQLAlchemy)]
    end

    Startup --> Tick
```


## Components and Interfaces

### `backend/data/loader.py` (new file)

The `DataLoader` module provides two pure loading functions. Neither function has side effects
beyond file I/O and logging; they do not touch the `AnomalyEngine` or any global state.

```python
def load_cicids(path: str) -> pd.DataFrame:
    """
    Read CICIDS2017/2018 CSV from `path` (file or directory of CSV files).
    - Drops NaN and infinite-value rows.
    - Drops columns not in CICIDS_FEATURE_COLUMNS, logging their names at WARNING.
    - Raises ValueError naming the first missing required column.
    - Casts numeric columns to float64.
    Returns a DataFrame with exactly 15 columns (see Data Models).
    """

def load_cert(path: str) -> pd.DataFrame:
    """
    Read CERT Insider Threat CSV from `path`.
    - Drops null rows; casts numeric columns to float64.
    - Drops extra columns, logging their names at WARNING.
    - Raises ValueError naming any missing required column; halts immediately.
    Returns a DataFrame with exactly 8 columns (see Data Models).
    """
```

Both functions use the module-level `logging.getLogger("sentinel")` logger.

### `backend/anomaly_engine.py` (modified)

Three new public methods are added to `AnomalyEngine`. The existing `fit_baseline` / `score_events`
interface is retained and `score_events` is updated to use `compute_entity_risk` internally.

```python
class AnomalyEngine:
    def __init__(
        self,
        contamination: float = 0.03,
        network_weight: float = 0.5,
        user_weight: float = 0.5,
    ): ...

    # --- existing (unchanged signatures) ---
    def fit_baseline(self, baseline_events: list[dict]) -> None: ...
    def score_events(self, events: list[dict]) -> list[dict]: ...

    # --- new ---
    def fit_network_flow(self, df: pd.DataFrame) -> None:
        """Train a dedicated IsolationForest on CICIDS_NUMERIC_COLS."""

    def score_network_flow(self, df: pd.DataFrame) -> np.ndarray:
        """Return a float64 array in [0.0, 1.0], one score per row."""

    def fit_user_behavior(self, df: pd.DataFrame) -> None:
        """Train a dedicated IsolationForest on CERT_NUMERIC_COLS."""

    def score_user_behavior(self, df: pd.DataFrame) -> np.ndarray:
        """Return a float64 array in [0.0, 1.0], one score per row."""

    def compute_entity_risk(
        self,
        network_score: float | None,
        user_score: float | None,
    ) -> float:
        """
        Weighted fusion: (network_weight * network_score + user_weight * user_score).
        Raises ValueError if both are None.
        Returns the non-None score unchanged when only one signal is available.
        """
```

The `score_events` method is updated to call `score_network_flow` (if `_nf_fitted`) and
`score_user_behavior` (if `_ub_fitted`) on each event's fields, then combine via
`compute_entity_risk`. If neither specialist model is fitted, it falls back to the legacy
single-model path so the demo still works with `generate_baseline_stream`.


### `backend/mitre_data.py` (modified)

`build_attack_graph()` is replaced by `load_attack_graph()`. `predict_next_techniques()` is
unchanged. The hard-coded `TECHNIQUES` dict and `PROGRESSION_EDGES` list are kept as the
offline fallback graph.

```python
CACHE_PATH = Path("data/mitre_cache/enterprise_attack.pkl")
STIX_URL = "https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json"
CACHE_TTL_DAYS = 7

def load_attack_graph() -> nx.DiGraph:
    """
    1. If CACHE_PATH exists and mtime < 7 days: load from pickle, return.
    2. If CACHE_PATH exists but mtime >= 7 days: attempt re-fetch; on failure use stale cache.
    3. If CACHE_PATH absent: attempt fetch; on failure use hard-coded fallback.
    4. If CACHE_PATH exists but pickle.load() fails: log warning, delete file, re-fetch.
    Node attributes: name, tactic, external_id; sub-techniques also carry parent_id.
    """

def predict_next_techniques(current_technique: str, graph: nx.DiGraph, top_k: int = 3) -> list[dict]:
    """Unchanged — operates on any nx.DiGraph with the standard node attributes."""
```

The STIX parsing logic iterates the bundle's `objects` array, filters for
`type == "attack-pattern"`, extracts `external_references[0].external_id` as the T-number,
`kill_chain_phases[0].phase_name` as the tactic, and `name`. Directed edges are added between
techniques that share a tactic and are linked via `x_mitre_detection` or kill-chain order.

### `backend/attribution_agent.py` (modified)

The `anthropic` import is replaced with a module-level dispatcher that reads `LLM_PROVIDER`
at import time and constructs the appropriate client (or `None` for offline).

```python
# Module-level initialisation — runs once at import time
_provider = os.getenv("LLM_PROVIDER", "").lower()
_client = _build_client(_provider)   # returns (provider_tag, client_obj | None)

def attribute_and_predict(entity_id: str, technique_sequence: list[str]) -> dict:
    """Signature unchanged."""

def _build_client(provider: str):
    if provider == "gemini":
        # import google.generativeai, read GEMINI_API_KEY
    elif provider == "groq":
        # import groq, read GROQ_API_KEY
    elif provider == "":
        return None   # offline template
    else:
        log.warning("Unrecognized LLM_PROVIDER=%r; accepted: gemini, groq. Using offline fallback.", provider)
        return None

def _generate_reasoning(...) -> str:
    """Wraps all API calls in try/except; falls back to offline template on any exception."""
```

`attribute_and_predict()` signature and return shape are unchanged, so `main.py` requires no
edits to support new providers.

### `backend/orchestrator.py` (modified)

The in-memory `self.audit_log: list[dict]` and `self.pending: dict` are replaced with
SQLAlchemy ORM operations. All public method signatures are preserved.

```python
class Orchestrator:
    def __init__(self, db_path: str = "data/sentinel.db"):
        # Initialise SQLAlchemy engine; create tables; reload state from DB.

    def handle_event(self, entity_id, technique, confidence) -> dict: ...
    def approve(self, action_id, approve) -> dict: ...
    def get_audit_log(self) -> list[dict]:   # sorted by ts DESC
    def get_pending(self) -> list[dict]:     # status=pending_approval AND resolved_at IS NULL
```

`resolved_at` is set on `auto_executed` actions immediately (equal to `executed_at`) and on
`approved`/`denied` actions at decision time.

### `backend/main.py` (modified)

Key changes only — no endpoint paths or response fields are removed:

- `startup()` calls `DataLoader.load_cicids()` → `engine.fit_network_flow()` then
  `DataLoader.load_cert()` → `engine.fit_user_behavior()`; on `ValueError` falls back to
  `generate_baseline_stream()` + `engine.fit_baseline()` and sets `data_warning = True`.
- `startup()` calls `mitre_data.load_attack_graph()`; on failure sets `mitre_status = "fallback"`.
- Every event entering `stream_tick()` gets `ingested_at = datetime.utcnow().isoformat()`.
- Flagged events get `detected_at = datetime.utcnow().isoformat()` after `score_events()`.
- `mttd_comparison()` computes real averages from accumulated timestamps.
- Module-level `entity_technique_history` dict is replaced by SQLAlchemy ORM calls to
  `EntityTechniqueHistory` table (reads/writes go through the `Orchestrator` DB session).
- A `logging.getLogger("sentinel")` logger is configured once at module level.


## Data Models

### CICIDS Feature Set (`CICIDS_FEATURE_COLUMNS`)

15 columns selected from the raw CICIDS2017/2018 CSVs. The `label` column is retained in the
DataFrame returned by `load_cicids` but excluded when `fit_network_flow` builds the feature
matrix passed to `IsolationForest`.

| Column | Type | Notes |
|---|---|---|
| `duration_s` | float64 | Flow duration in seconds |
| `protocol` | float64 | Protocol number (e.g. 6=TCP, 17=UDP) |
| `src_port` | float64 | Source port |
| `dst_port` | float64 | Destination port |
| `total_fwd_packets` | float64 | Forward packet count |
| `total_bwd_packets` | float64 | Backward packet count |
| `total_bytes_fwd` | float64 | Total bytes forward |
| `total_bytes_bwd` | float64 | Total bytes backward |
| `fwd_pkt_len_mean` | float64 | Mean forward packet length |
| `bwd_pkt_len_mean` | float64 | Mean backward packet length |
| `flow_bytes_per_s` | float64 | Bytes/second |
| `flow_pkts_per_s` | float64 | Packets/second |
| `fin_flag_count` | float64 | FIN flag count |
| `syn_flag_count` | float64 | SYN flag count |
| `rst_flag_count` | float64 | RST flag count |
| `label` | str | "BENIGN" or attack class (excluded from training matrix) |

### CERT Feature Set (`CERT_FEATURE_COLUMNS`)

8 columns. `label` is excluded when `fit_user_behavior` builds the training matrix.

| Column | Type | Notes |
|---|---|---|
| `login_hour` | float64 | Hour of day (0–23) |
| `session_duration_min` | float64 | Session length in minutes |
| `distinct_devices` | float64 | Number of unique devices used |
| `file_access_count` | float64 | Files accessed in session |
| `off_hours_login` | float64 | Boolean flag (0/1) |
| `removable_media_use` | float64 | Boolean flag (0/1) |
| `email_recipients_count` | float64 | Unique email recipients |
| `label` | str | "normal" or "malicious" |

### SQLite Schema

Two tables managed via SQLAlchemy ORM (declarative base). The file is stored at `DB_PATH`
(default: `data/sentinel.db`).

```sql
CREATE TABLE audit_log (
    id            TEXT PRIMARY KEY,   -- UUID string
    ts            TEXT NOT NULL,      -- ISO-8601 datetime of first record
    entity        TEXT NOT NULL,
    technique     TEXT NOT NULL,
    action        TEXT NOT NULL,
    label         TEXT NOT NULL,
    blast_radius  INTEGER NOT NULL,
    confidence    REAL NOT NULL,
    status        TEXT NOT NULL,      -- ActionStatus enum value
    executed_at   TEXT,               -- ISO-8601, set when auto-executed
    resolved_at   TEXT                -- ISO-8601, set on final resolution
);

CREATE TABLE entity_technique_history (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    entity_id     TEXT NOT NULL,
    technique     TEXT NOT NULL,
    observed_at   TEXT NOT NULL       -- ISO-8601
);
CREATE INDEX idx_eth_entity ON entity_technique_history(entity_id);
```

The `Orchestrator` reads both tables at `__init__` time to restore in-memory state across
restarts.


### Startup Data-Flow Sequence

```mermaid
sequenceDiagram
    participant S as startup()
    participant DL as DataLoader
    participant AE as AnomalyEngine
    participant ML as MITRELoader
    participant H as /health state

    S->>DL: load_cicids(CICIDS_PATH)
    alt success
        DL-->>AE: fit_network_flow(df)
    else ValueError
        S->>AE: generate_baseline_stream() + fit_baseline()
        S->>H: data_warning = True
    end

    S->>DL: load_cert(CERT_PATH)
    alt success
        DL-->>AE: fit_user_behavior(df)
    else ValueError
        S->>AE: fit_baseline() if not already done
        S->>H: data_warning = True
    end

    S->>ML: load_attack_graph()
    alt success (fetch or cache)
        ML-->>S: full nx.DiGraph (N nodes)
    else network error + no cache
        ML-->>S: 7-node fallback graph
        S->>H: mitre_status = "fallback"
    end
```


## Correctness Properties

*A property is a characteristic or behavior that should hold true across all valid executions
of a system — essentially, a formal statement about what the system should do. Properties serve
as the bridge between human-readable specifications and machine-verifiable correctness guarantees.*

### Reflection: Pre-Write Consolidation

Before writing the final properties, redundancies identified in the prework are resolved:

- **1.6 (score_network_flow bounds) and 1.8 (idempotency)** are distinct: bounds checks and
  idempotency check different invariants. Both are kept.
- **2.7 and 2.8** (score_user_behavior bounds) are logically identical — the "round-trip
  correctness" framing in 2.8 adds nothing beyond the bound in 2.7. They are merged into
  a single property.
- **5.6 and 5.7** (node attributes) share the "every node in the graph must have attributes"
  pattern and are combined into a single comprehensive node-attributes property.
- **6.1 and 6.2** (timestamp ordering: `detected_at >= ingested_at`) are combined into one
  property since they describe the same invariant from two angles.
- **6.4 and 6.5** (MTTD/MTTR arithmetic) both test timestamp-difference mean computation and
  are combined into a single timestamp-arithmetic property.
- **7.6 and 9.6** (LLM fallback on exception) are the same property stated twice. Merged.
- **8.4 and 8.5** (audit log sort order and pending filter) are distinct invariants. Both kept.

After reflection, 9 distinct properties remain.

---

### Property 1: `score_network_flow` output is bounded in [0.0, 1.0]

*For any* DataFrame whose columns satisfy the CICIDS numeric contract (`CICIDS_NUMERIC_COLS`),
after `fit_network_flow` has been trained, `score_network_flow` SHALL return a NumPy array
where every element `s` satisfies `0.0 <= s <= 1.0`.

**Validates: Requirements 1.6**

---

### Property 2: `score_network_flow` is idempotent

*For any* DataFrame satisfying the CICIDS numeric contract, calling `score_network_flow` twice
on the same DataFrame with no intervening `fit_network_flow` call SHALL return arrays that are
element-wise equal (within floating-point epsilon).

**Validates: Requirements 1.8**

---

### Property 3: `score_user_behavior` output is bounded in [0.0, 1.0]

*For any* DataFrame whose columns satisfy the CERT numeric contract (`CERT_NUMERIC_COLS`),
after `fit_user_behavior` has been trained, `score_user_behavior` SHALL return a NumPy array
where every element `s` satisfies `0.0 <= s <= 1.0`.

**Validates: Requirements 2.7, 2.8**

---

### Property 4: `compute_entity_risk` output is bounded in [0.0, 1.0]

*For any* pair of scores `(n, u)` where each is either `None` or a float in [0.0, 1.0], and
*for any* weight pair `(w_n, w_u)` with `w_n + w_u == 1.0` (within 1e-9), calling
`compute_entity_risk(n, u)` SHALL return a float `r` satisfying `0.0 <= r <= 1.0`
(excluding the all-`None` case, which raises `ValueError`).

**Validates: Requirements 3.1, 3.3**


---

### Property 5: STIX bundle node count equals `attack-pattern` object count

*For any* valid STIX bundle JSON document with `N` objects of type `"attack-pattern"`,
`load_attack_graph` (with HTTP mocked to return that bundle) SHALL return a `nx.DiGraph`
with exactly `N` nodes.

**Validates: Requirements 5.9**

---

### Property 6: Every node in the loaded graph has required attributes

*For any* graph returned by `load_attack_graph` (regardless of whether it was loaded from
cache, freshly fetched, or the hard-coded fallback), every node `v` in the graph SHALL
satisfy:
- `graph.nodes[v]["name"]` is a non-empty string,
- `graph.nodes[v]["tactic"]` is a non-empty string,
- `graph.nodes[v]["external_id"]` is a non-empty string matching the pattern `T\d{4}(\.\d{3})?`,
- if `"." in graph.nodes[v]["external_id"]` then `graph.nodes[v]["parent_id"]` exists and
  equals `graph.nodes[v]["external_id"].split(".")[0]`.

**Validates: Requirements 5.6, 5.7**

---

### Property 7: `detected_at` is never earlier than `ingested_at`

*For any* batch of events processed by `POST /stream/tick`, every event in the response that
carries a `detected_at` field SHALL satisfy `detected_at >= ingested_at` when both are
interpreted as ISO-8601 datetimes (i.e., detection cannot be recorded before ingestion).

**Validates: Requirements 6.1, 6.2**

---

### Property 8: LLM provider fallback on any exception

*For any* exception type raised by the configured LLM client during `_generate_reasoning`
(including `Exception` subclasses), `attribute_and_predict` SHALL return a dict whose
`"campaign_hypothesis"` field is a non-empty string produced by the offline template, and
SHALL NOT propagate the exception to the caller.

**Validates: Requirements 7.6, 9.6**

---

### Property 9: `get_audit_log` returns entries sorted by `ts` descending

*For any* set of audit-log entries persisted with distinct `ts` values, `get_audit_log()`
SHALL return a list where for every adjacent pair `(entries[i], entries[i+1])`,
`entries[i]["ts"] >= entries[i+1]["ts"]` (most-recent first).

**Validates: Requirements 8.4**


## Error Handling

All error conditions are mapped to explicit HTTP responses and logged at `ERROR` level via the
`sentinel` logger. The table below is exhaustive for foreseeable failures:

| Condition | Handler | HTTP Response | Log level |
|---|---|---|---|
| `score_events` before `fit_baseline` | `/stream/tick` | 503 `{"detail": "model not ready"}` | ERROR |
| DataLoader `ValueError` at startup | `startup()` | — (fall back, set `data_warning`) | WARNING |
| MITRELoader fetch failure, no cache | `startup()` | — (use fallback graph, set `mitre_status`) | WARNING |
| MITRELoader pickle corruption | `load_attack_graph` | — (delete, re-fetch) | WARNING |
| LLM API exception | `_generate_reasoning` | — (use offline template) | WARNING |
| Unrecognized `LLM_PROVIDER` | `_build_client` | — (use offline template) | WARNING |
| Missing SDK / API key | `_build_client` | — (use offline template) | WARNING |
| SQLite write failure | `Orchestrator` | 500 `{"detail": "persistence layer unavailable"}` | ERROR |
| `action_id` not found / already resolved | `/orchestrator/decision/{id}` | 404 `{"detail": "action not found or already resolved"}` | — |
| `action_id` not a valid UUID | `/orchestrator/decision/{id}` | 422 (FastAPI path validator) | — |
| DB_PATH parent dir does not exist | `startup()` | Raises `IOError` before accepting requests | ERROR |

### Fallback Hierarchy

```
DataLoader → [ValueError] → generate_baseline_stream()  → data_warning = True
MITRELoader → [fetch error, no cache] → 7-node hard-coded graph → mitre_status = "fallback"
MITRELoader → [fetch error, stale cache] → stale cache   → mitre_status = "stale_cache"
LLM client  → [any exception] → offline template          → logged as WARNING
```


## Testing Strategy

### Dual Testing Approach

Unit tests cover specific examples, edge cases, and error conditions. Property-based tests
verify the 9 universal correctness properties above across hundreds of generated inputs.
Together they provide comprehensive coverage without redundancy: unit tests catch concrete
contract violations, property tests verify general algorithmic correctness.

### Property-Based Testing

**Library**: `hypothesis` (Python) — the standard PBT library for the Python ecosystem.
Each property test is configured with `@settings(max_examples=200)` to run at least 200
randomized inputs per property.

Each test is tagged with a comment in the form:
`# Feature: sentinel-hardening, Property N: <property_text>`

Property test summary:

| Property | Test description | Hypothesis strategies |
|---|---|---|
| P1: `score_network_flow` bounds | Generate DataFrames with CICIDS numeric cols, assert all scores in [0,1] | `st.floats`, `st.integers`, `st.from_type(pd.DataFrame)` |
| P2: `score_network_flow` idempotency | Same DataFrame scored twice → identical arrays | Same as P1 |
| P3: `score_user_behavior` bounds | Generate DataFrames with CERT numeric cols, assert all scores in [0,1] | `st.floats`, `st.integers` |
| P4: `compute_entity_risk` bounds | Random (n, u) in [0,1] or None, random weights summing to 1 | `st.floats(0,1)`, `st.none()`, `st.one_of` |
| P5: STIX node count | Generate synthetic STIX bundle with N attack-patterns, mock HTTP, assert graph has N nodes | `st.integers(min_value=1, max_value=500)` |
| P6: Node attribute completeness | Same synthetic STIX bundles, assert all required attributes on every node | Same as P5 |
| P7: `detected_at >= ingested_at` | Mock events through `/stream/tick`, assert timestamp ordering | `st.datetimes`, `st.lists` |
| P8: LLM fallback on any exception | Generate arbitrary exception instances, mock client to raise them | `st.sampled_from([ValueError, ConnectionError, TimeoutError, ...])` |
| P9: `get_audit_log` sort order | Insert entries with random timestamps, assert descending order | `st.datetimes`, `st.integers` |

### Unit Tests

Unit tests (pytest, no Hypothesis) cover:

- `load_cicids`: missing required column → `ValueError`; extra columns → dropped + warning;
  NaN/inf rows dropped; empty file → `ValueError`.
- `load_cert`: same contract as above for CERT columns; empty DataFrame → `ValueError`.
- `AnomalyEngine.fit_network_flow` / `fit_user_behavior`: calling `score_*` before `fit_*` →
  `RuntimeError`; `fit_user_behavior(empty_df)` → `ValueError`.
- `compute_entity_risk`: both `None` → `ValueError`; one `None` → identity; custom weights
  are respected.
- `load_attack_graph`: cache hit (fresh) → no HTTP; cache hit (stale) → re-fetch; cache miss
  → fetch; corrupted cache → delete + re-fetch; network error + no cache → fallback graph;
  network error + stale cache → stale cache + warning.
- `Orchestrator`: `get_pending()` returns only `pending_approval` + `resolved_at IS NULL`;
  `approve()` sets `resolved_at`; DB write failure → `IOError`.
- `mttd_comparison()`: fewer than 2 flagged events → `null`; fewer than 1 resolved → `null`;
  correct arithmetic with known timestamps.
- `/orchestrator/decision/{action_id}`: unknown ID → HTTP 404; non-UUID string → HTTP 422.

### Integration Tests

Integration tests validate end-to-end wiring with real SQLite (in-memory via `:memory:`) and
mocked HTTP:

- Full `/stream/tick` → audit log row written to DB → `/orchestrator/audit-log` returns it.
- Restart simulation: write entries via `Orchestrator`, recreate instance, verify entries
  restored.
- `load_attack_graph` with mocked `requests.get` returning a small STIX bundle.

### Regression Tests

No endpoint paths, response field names, or behavior visible to the frontend should change.
A regression suite asserts:

- All existing endpoint paths respond with HTTP 200 (or their documented error codes).
- The `anomaly_score`, `flagged`, `top_features` fields are present in every `score_events`
  output.
- `mttd_comparison()` still returns `baseline_soc_mttd_hours`, `baseline_soc_mttr_hours`,
  `note` (the new `baseline_source` field is additive and not tested for absence).

