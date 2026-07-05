# Sentinel — Team Handoff

Quick orientation for teammates pulling this repo. Read this first, then README.md for full setup detail.

---

## What's been built so far (the hardening pass)

The original prototype had a lot of scaffolding that looked real but wasn't — fake training data, hardcoded metrics, an LLM we can't actually use in the demo, and state that vanished on every restart. This hardening pass fixes all of that. Here's what each task did, in plain English:

**Task 1 — Real training data (two datasets)**
Instead of training the anomaly detector on made-up events, it now loads two real public datasets: CICIDS2017/2018 (network traffic captures from a Canadian cybersecurity lab) for network-level signals like bytes transferred and connection patterns, and the CERT Insider Threat dataset (CMU) for user-behaviour signals like off-hours logins and device switching. These train two separate models that get fused into one risk score per entity. The live demo stream is still synthetic — we don't have access to real infrastructure — but the detector is now calibrated on real attack data. The README documents exactly which is which.

**Task 2 — Full MITRE ATT&CK framework**
The original code had 7 hand-picked attack techniques hardcoded. It now downloads the actual MITRE ATT&CK Enterprise bundle (~600 techniques and sub-techniques) on first startup, parses it into a graph, and caches it locally so it doesn't re-fetch every time. If there's no internet, it falls back to the original 7-technique graph so the demo never breaks on stage. The attribution agent now reasons across the full framework, not just our demo chain.

**Task 3 — Real measured MTTD/MTTR (not made-up numbers)**
The dashboard's "204 days vs 3 seconds" comparison was previously hardcoded fiction. It now measures real timestamps: when an event enters the pipeline, when it gets flagged, and when the orchestrator resolves it. The 204-day baseline is the IBM Cost of a Data Breach 2023 report figure (citable, with URL). The platform-side numbers are computed from actual runs — so after a few ticks of the demo, the comparison becomes real.

**Task 4 — Free LLM (no more Anthropic)**
The original used Claude, which requires a paid API key we can't reliably have during a hackathon. The attribution agent now supports Google Gemini (free tier, gemini-1.5-flash) and Groq (free tier, llama-3.1-8b-instant), selectable via an environment variable. If no key is set at all, it falls back to the offline template and the demo still works. Nobody needs an Anthropic account anymore.

**Task 5 — Persistent storage (data survives restarts)**
The audit log and entity threat histories used to live in Python dictionaries that disappeared every time the server restarted. Both are now stored in a local SQLite database via SQLAlchemy. The audit trail is durable across restarts — which directly satisfies one of the judging criteria ("full auditability of every automated action"). The database is created automatically on first startup.

**Task 6 — Real error handling**
Previously, bad inputs or a missing dataset would either silently do nothing or crash the entire server with an unhandled exception. Every endpoint now returns a meaningful HTTP error code (503 if the model isn't ready, 404 if an action doesn't exist, 500 if the database is unavailable), logs the failure with context, and — where possible — degrades gracefully instead of crashing.

---

## How to get running locally

**Short version** — see README.md for full detail.

```bash
cd backend
python3 -m venv venv && source venv/bin/activate
pip install -r requirements.txt
cp ../.env.example .env   # then edit .env with your keys
uvicorn main:app --reload --port 8000
```

```bash
cd frontend
npm install && npm run dev
```

**Environment variables you need to set in `.env`:**

| Variable | What it does | Where to get it |
|---|---|---|
| `LLM_PROVIDER` | Set to `gemini` or `groq` (or leave blank for offline) | — |
| `GEMINI_API_KEY` | Your Gemini API key (if using Gemini) | [aistudio.google.com](https://aistudio.google.com) — free, no billing needed |
| `GROQ_API_KEY` | Your Groq API key (if using Groq) | [console.groq.com](https://console.groq.com) — free tier available |
| `CICIDS_PATH` | Path to your CICIDS2017/2018 CSV file or folder | [unb.ca/cic/datasets](https://www.unb.ca/cic/datasets/ids-2017.html) — free download, ~8 GB |
| `CERT_PATH` | Path to your CERT Insider Threat CSV | [kaggle.com/datasets/cinliu/cert-insider-threat](https://www.kaggle.com/datasets/cinliu/cert-insider-threat) — free with Kaggle account |
| `DB_PATH` | Where to store the SQLite file (default: `data/sentinel.db`) | Leave unset — it auto-creates |

**You don't need the real datasets to run the demo.** If `CICIDS_PATH` and `CERT_PATH` are unset, the backend falls back to the synthetic baseline automatically. The `/health` endpoint will show `"data_warning": true` so you know which mode you're in.

---

## Module ownership map

Who owns what — based on the original 4-person work plan split:

| File | Role | What it does |
|---|---|---|
| `backend/anomaly_engine.py` | **Anomaly Engine (Person A)** | IsolationForest training and scoring; now has dual-signal (network + user) fusion |
| `backend/data/loader.py` | **Anomaly Engine (Person A)** | New — loads CICIDS and CERT CSVs; only touched for dataset work |
| `backend/data_generator.py` | **Anomaly Engine (Person A)** | Demo stream only — generates fake live events for the dashboard; do not use for training |
| `backend/mitre_data.py` | **Attribution (Person B)** | MITRE ATT&CK graph; now fetches the full STIX bundle with caching |
| `backend/attribution_agent.py` | **Attribution (Person B)** | LLM reasoning layer; now supports Gemini/Groq/offline |
| `backend/orchestrator.py` | **Orchestrator (Person C)** | Playbooks, approval gates, audit log; now backed by SQLite |
| `backend/main.py` | **Dashboard / Integration (Person D)** | FastAPI app; wires everything together, error handling, MTTD/MTTR |
| `frontend/src/App.tsx` | **Dashboard (Person D)** | Layout and polling loop |
| `frontend/src/api.ts` | **Dashboard (Person D)** | Backend API client — update here if endpoint shapes change |
| `frontend/src/components/EventFeed.tsx` | **Dashboard (Person D)** | Live event stream panel |
| `frontend/src/components/PendingApprovals.tsx` | **Dashboard (Person D)** | Human approval queue |
| `frontend/src/components/AuditLog.tsx` | **Dashboard (Person D)** | Audit trail panel |
| `frontend/src/components/MetricsBar.tsx` | **Dashboard (Person D)** | MTTD/MTTR comparison bar |

---

## What's NOT done yet / what's next

**The novel/differentiating feature is still TBD.** The hardening pass deliberately didn't add any new features — it just made the existing ones real and defensible. The four candidate directions from the original work plan (digital twin, vulnerability prioritisation agent, explainability/compliance layer, multi-agent consensus) are all still on the table. Your team needs to decide which one to build for the final demo. Pick one.

**The frontend hasn't been touched in this pass.** All the API endpoint paths and response shapes are preserved — the frontend should still work against the hardened backend without any changes. However, there are two things to verify when Tasks 5 and 6 land:

- `/orchestrator/audit-log` now returns entries sorted newest-first from SQLite — confirm `AuditLog.tsx` handles that order correctly (it should, but check).
- `/metrics/mttd-comparison` now returns a new `baseline_source` field — the frontend ignores unknown fields, so this is safe, but if you want to display the citation in the UI you'll need a small frontend update.

**Known limitations and TODOs from this hardening pass:**

- The CICIDS dataset is ~8 GB uncompressed. Downloading it on a slow connection the night before a demo is a bad idea — do it early and store it somewhere central the team can all access.
- The STIX cache lives at `backend/data/mitre_cache/enterprise_attack.pkl`. On first startup with internet access this fetches ~10 MB. On subsequent startups (within 7 days) it loads from cache. If you're demoing offline, make sure the cache has been populated first by running the server once with internet.
- Gemini and Groq free tiers have rate limits (Gemini: 15 requests/minute; Groq: 30 requests/minute). The demo polls every 4 seconds with a 15% attack injection rate — at normal demo cadence you're well under the limit. If a judge hammers the endpoint, you'll see fallback to the offline template, which is fine.
- The SQLite database (`data/sentinel.db`) is git-ignored. Each person runs their own local DB. There is no shared or cloud DB — this is intentional for a hackathon setup.
- `score_events` falls back to the legacy single-model path if neither CICIDS nor CERT data was loaded. The anomaly scores are still valid, just trained on synthetic data instead.

---

## Before you push or pull

- **Never commit `.env`** — it contains API keys. It's in `.gitignore` but double-check before `git add .`.
- **Never commit dataset files** — `data/*.csv` and `data/mitre_cache/*.pkl` are git-ignored. Don't force-add them. Each person downloads their own copy.
- **Never commit `data/sentinel.db`** — it's git-ignored. Everyone runs their own local database.
- **Pull before you start work each session.** Multiple people are touching the backend. Run `git pull origin main` (or your branch) before writing a single line of code each day.
- **Work on feature branches, not main.** Create a branch per task (`git checkout -b feat/anomaly-dual-signal`), do your work, then open a PR. Don't push directly to main.
- **The `.env.example` file is safe to commit and should be kept up to date.** It shows which variables exist without containing any real values.
