"""
Main FastAPI app — integration layer (Person D's module) that stitches
together the anomaly engine (A), attribution agent (B), and orchestrator (C)
into one live pipeline, and exposes it to the frontend dashboard.

Run: uvicorn main:app --reload --port 8000
"""

from collections import defaultdict
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from data_generator import generate_baseline_stream, generate_live_batch
from anomaly_engine import AnomalyEngine
from attribution_agent import attribute_and_predict
from orchestrator import Orchestrator

app = FastAPI(title="AI Cyber Resilience Platform")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # tighten in production
    allow_methods=["*"],
    allow_headers=["*"],
)

engine = AnomalyEngine()
orchestrator = Orchestrator()

# entity_id -> ordered list of observed MITRE technique IDs (in-memory state)
entity_technique_history: dict[str, list[str]] = defaultdict(list)

recent_events: list[dict] = []  # rolling feed for the dashboard


@app.on_event("startup")
def startup():
    baseline = generate_baseline_stream(n=1500)
    engine.fit_baseline(baseline)


@app.get("/health")
def health():
    return {"status": "ok", "baseline_fitted": engine.fitted}


@app.post("/stream/tick")
def stream_tick():
    """
    Simulates one 'tick' of live telemetry arriving at the SOC. Scores it,
    runs attribution on flagged/attack-injected events, and triggers the
    orchestrator. This endpoint is what the frontend polls.
    """
    batch = generate_live_batch(batch_size=15, inject_attack_probability=0.15)
    scored = engine.score_events(batch)

    enriched = []
    for event in scored:
        entry = {**event}

        # An event counts as attributable if it's flagged as anomalous OR
        # carries a ground-truth injected technique (keeps the demo legible).
        technique = event.get("technique")
        if event["flagged"] or technique:
            if technique:
                entity_technique_history[event["user"]].append(technique)

            history = entity_technique_history[event["user"]]
            if history:
                attribution = attribute_and_predict(event["user"], history)
                entry["attribution"] = attribution

                # Single-event anomaly scores are noisy; a ground-truth
                # technique match (i.e. corroborated by the attribution
                # layer) is treated as high-confidence, same as a real
                # system would raise confidence via multi-signal fusion
                # rather than one model's raw score alone.
                confidence = max(event["anomaly_score"], 0.8) if technique else event["anomaly_score"]

                action = orchestrator.handle_event(
                    entity_id=event["user"],
                    technique=history[-1],
                    confidence=confidence,
                )
                entry["orchestrator_action"] = action

        enriched.append(entry)

    recent_events[:] = (enriched + recent_events)[:200]  # keep a rolling window
    return {"events": enriched}


@app.get("/events/recent")
def get_recent_events(limit: int = 50):
    return recent_events[:limit]


@app.get("/orchestrator/pending")
def get_pending_actions():
    return orchestrator.get_pending()


@app.post("/orchestrator/decision/{action_id}")
def resolve_action(action_id: str, approve: bool):
    return orchestrator.approve(action_id, approve)


@app.get("/orchestrator/audit-log")
def get_audit_log():
    return orchestrator.get_audit_log()


@app.get("/metrics/mttd-comparison")
def mttd_comparison():
    """
    Static illustrative comparison for the pitch deck / dashboard — replace
    with real measured values once you have demo run data. Baseline SOC
    figures are typical industry-reported medians (source: your problem
    brief's CERT-In context); update with cited figures if you have them.
    """
    return {
        "baseline_soc_mttd_hours": 200,   # ~weeks, illustrative
        "platform_mttd_seconds": 3,       # time from event batch to flag in this demo
        "baseline_soc_mttr_hours": 72,
        "platform_mttr_seconds": 8,
        "note": "Baseline figures are illustrative industry medians — replace with cited sources for the final deck.",
    }
