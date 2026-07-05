# Sentinel — AI Cyber Resilience Platform (Hackathon Prototype)

A working prototype for the "AI-Driven Cyber Resilience for Critical National
Infrastructure" challenge: a closed-loop pipeline that generates synthetic
SOC telemetry, scores it for behavioral anomalies, attributes flagged
activity to MITRE ATT&CK techniques with LLM-generated reasoning, and
orchestrates simulated containment actions with human-approval gates —
all visualized in a live dashboard.

## Tech Stack (and why)

| Layer | Choice | Why |
|---|---|---|
| Backend API | **FastAPI (Python)** | Async, fast to iterate on, auto-generated OpenAPI docs at `/docs` for free — useful when demoing to judges |
| Anomaly detection | **scikit-learn IsolationForest** | Unsupervised — matches the brief's "not signature-based" requirement, trains in milliseconds, no GPU needed |
| Knowledge graph | **NetworkX** | Enough to model MITRE ATT&CK technique progression for a 5-day build; swappable for Neo4j if you want the "graph AI" story to look more production-grade |
| LLM reasoning | **Anthropic Claude API** | Turns a technique ID into an analyst-readable campaign hypothesis + recommended action; the code falls back to a template if no API key is set, so the demo never breaks on stage |
| Frontend | **React + TypeScript + Vite** | Fast dev server, hot reload during the hackathon, no build-tool fights |
| Styling | Plain CSS with design tokens (no framework) | One less dependency to break under demo pressure; still fully custom-themed |

## Project Structure

```
project/
├── backend/
│   ├── main.py                # FastAPI app — integration layer (Person D)
│   ├── data_generator.py      # Synthetic telemetry + attack scenarios (Person A)
│   ├── anomaly_engine.py      # Isolation Forest baselining + scoring (Person A)
│   ├── mitre_data.py          # MITRE ATT&CK technique graph (Person B)
│   ├── attribution_agent.py   # Attribution + prediction + LLM reasoning (Person B)
│   ├── orchestrator.py        # Playbooks, approval gates, audit log (Person C)
│   └── requirements.txt
└── frontend/
    ├── src/
    │   ├── App.tsx             # Layout + polling loop (Person D)
    │   ├── api.ts               # Backend client
    │   ├── index.css            # Design tokens / SOC console theme
    │   └── components/
    │       ├── EventFeed.tsx
    │       ├── PendingApprovals.tsx
    │       ├── AuditLog.tsx
    │       └── MetricsBar.tsx
    └── package.json
```

This mirrors the 4-person module split from the work plan — each file above
is a natural git-branch boundary so you can build in parallel without
stepping on each other.

## Setup

### 1. Backend

```bash
cd backend
python3 -m venv venv
source venv/bin/activate          # Windows: venv\Scripts\activate
pip install -r requirements.txt

# Optional — enables real LLM-generated campaign reasoning.
# Without this, the system uses a template fallback and still works fully.
export ANTHROPIC_API_KEY=sk-ant-...

uvicorn main:app --reload --port 8000
```

Visit `http://localhost:8000/docs` to see and test every endpoint interactively.

### 2. Frontend

```bash
cd frontend
npm install
npm run dev
```

Visit `http://localhost:5173`. It polls the backend every 4 seconds — no
manual refresh needed. Approve/deny buttons on pending actions call the
orchestrator directly and the dashboard updates live.

## How the Demo Flow Works

1. On backend startup, `AnomalyEngine` fits a baseline on 1,500 synthetic
   "normal" events (logins, file reads, VPN connects — mostly boring).
2. The frontend polls `POST /stream/tick` every 4s, which generates a fresh
   batch of telemetry with a **15% chance of injecting a realistic low-and-slow
   attack chain** (recon → initial access → persistence → privilege escalation
   → lateral movement → collection → exfiltration).
3. Every event is scored by the Isolation Forest. Flagged events (or events
   carrying a ground-truth injected technique) get passed to the attribution
   agent, which maps them to MITRE ATT&CK, predicts the likely next stage,
   and asks Claude for a 2–3 sentence campaign hypothesis + recommended action.
4. The orchestrator matches the technique to a playbook. Low blast-radius
   actions (e.g. "alert only") auto-execute; anything above the threshold
   (isolate endpoint, block segment traffic) goes into a **pending approval**
   queue shown in the dashboard, where a human clicks Approve/Deny.
5. Every decision — automatic or human — is written to the audit log,
   visible in the right-hand panel, satisfying the brief's "full auditability
   of every automated action" evaluation criterion.

Refresh the page a few times (or just let it poll for ~30–60 seconds) and
you'll see an attack chain unfold end-to-end — that's your demo video.

## What to Build Next (Day 4 — Novel Features)

See the work plan doc for the four candidate "novel feature" additions
(digital twin, vulnerability prioritization agent, explainability/compliance
layer, multi-agent consensus checking). The codebase is structured so any
of these bolt onto an existing module:

- **Digital twin** → new frontend panel + a `topology.py` backend module
  feeding a network graph visualization (e.g. using `react-flow` or D3).
- **Vulnerability prioritization** → new `vuln_agent.py` alongside
  `attribution_agent.py`, reusing the same RAG/graph pattern over a sample
  CVE feed (e.g. NVD JSON feeds).
- **Multi-agent consensus** → wrap `attribution_agent.py`'s LLM call in a
  second "adversarial" Claude call that argues against the first hypothesis,
  and only escalate confidence if they agree.

## Known Simplifications (be ready to explain these to judges)

- Telemetry is synthetic — call this out proactively in your pitch as a
  deliberate choice given no access to real critical infrastructure logs,
  not a limitation you're hiding.
- MITRE ATT&CK data is a hand-picked subset (7 techniques) matching the
  attack chain, not the full framework — swap in the live MITRE STIX feed
  (`https://github.com/mitre/cti`) if you have time on Day 4.
- Orchestrator "actions" are logged, not executed against real
  infrastructure — this is standard for a hackathon SOAR simulation.
- MTTD/MTTR baseline figures in `/metrics/mttd-comparison` are illustrative
  placeholders — replace with cited numbers (e.g. from CERT-In reports or
  industry SOC benchmarks) before your final pitch.
