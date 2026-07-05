import { TelemetryEvent } from "../api";

function severityBadge(e: TelemetryEvent) {
  if (e.flagged || e.technique) return <span className="badge critical">FLAGGED</span>;
  return <span className="badge ok">NORMAL</span>;
}

export default function EventFeed({ events }: { events: TelemetryEvent[] }) {
  return (
    <div className="panel">
      <div className="panel-header">
        <span className="panel-title">Live Telemetry Feed</span>
        <span className="mono" style={{ fontSize: 11, color: "var(--text-muted)" }}>
          {events.length} events
        </span>
      </div>
      <div className="panel-body">
        {events.length === 0 && <div className="empty-state">Waiting for telemetry…</div>}
        {events.map((e) => (
          <div key={e.id} className={`event-row ${e.flagged || e.technique ? "flagged" : ""}`}>
            <div className="event-top">
              <span>{new Date(e.ts).toLocaleTimeString()}</span>
              <span>score {e.anomaly_score.toFixed(2)}</span>
            </div>
            <div className="event-main">
              {severityBadge(e)} <b>{e.user}</b> @ {e.device} ({e.segment}) — {e.action}
              {e.technique && <span className="badge warn" style={{ marginLeft: 6 }}>{e.technique}</span>}
            </div>

            {e.attribution && (
              <>
                <div className="chain">
                  chain: {e.attribution.observed_chain.map((c) => c.tactic).join(" → ")}
                </div>
                <div className="attribution-box">{e.attribution.campaign_hypothesis}</div>
              </>
            )}

            {e.orchestrator_action && "status" in e.orchestrator_action && e.orchestrator_action.status !== "no_action" && (
              <div className="chain">
                orchestrator:{" "}
                <span className={e.orchestrator_action.status === "pending_approval" ? "badge warn" : "badge info"}>
                  {e.orchestrator_action.status}
                </span>{" "}
                — {e.orchestrator_action.label}
              </div>
            )}
          </div>
        ))}
      </div>
    </div>
  );
}
