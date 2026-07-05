import { useEffect, useRef, useState } from "react";
import { api, TelemetryEvent, PendingAction, Metrics } from "./api";
import EventFeed from "./components/EventFeed";
import PendingApprovals from "./components/PendingApprovals";
import AuditLog from "./components/AuditLog";
import MetricsBar from "./components/MetricsBar";

const POLL_INTERVAL_MS = 4000;

export default function App() {
  const [events, setEvents] = useState<TelemetryEvent[]>([]);
  const [pending, setPending] = useState<PendingAction[]>([]);
  const [auditLog, setAuditLog] = useState<PendingAction[]>([]);
  const [metrics, setMetrics] = useState<Metrics | null>(null);
  const [connected, setConnected] = useState(false);
  const mounted = useRef(true);

  async function refreshSideData() {
    try {
      const [p, a] = await Promise.all([api.pending(), api.auditLog()]);
      if (!mounted.current) return;
      setPending(p);
      setAuditLog(a);
    } catch {
      /* backend not reachable yet — handled by tick loop */
    }
  }

  async function tick() {
    try {
      const { events: newEvents } = await api.tick();
      if (!mounted.current) return;
      setConnected(true);
      setEvents((prev) => [...newEvents, ...prev].slice(0, 100));
      await refreshSideData();
    } catch {
      setConnected(false);
    }
  }

  useEffect(() => {
    mounted.current = true;
    api.metrics().then(setMetrics).catch(() => {});
    tick();
    const interval = setInterval(tick, POLL_INTERVAL_MS);
    return () => {
      mounted.current = false;
      clearInterval(interval);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  return (
    <div className="app">
      <div className="header">
        <div className="brand">
          <span className="brand-name">SENTINEL</span>
          <span className="brand-tag">AI Cyber Resilience Console — Critical Infrastructure</span>
        </div>
        <div className="status-pulse">
          <span className="dot" style={{ background: connected ? undefined : "var(--accent-red)" }} />
          {connected ? "LIVE — polling telemetry" : "DISCONNECTED — check backend on :8000"}
        </div>
      </div>

      <MetricsBar metrics={metrics} />

      <div className="grid">
        <EventFeed events={events} />
        <div style={{ display: "flex", flexDirection: "column", gap: 20 }}>
          <PendingApprovals pending={pending} onResolved={refreshSideData} />
          <AuditLog log={auditLog} />
        </div>
      </div>
    </div>
  );
}
