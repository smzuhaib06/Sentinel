import { Metrics } from "../api";

function fmtHours(h: number) {
  return h >= 24 ? `${(h / 24).toFixed(1)}d` : `${h}h`;
}

export default function MetricsBar({ metrics }: { metrics: Metrics | null }) {
  if (!metrics) return null;

  return (
    <div className="metrics-bar">
      <div className="metric-card">
        <div className="metric-label">Baseline SOC — MTTD</div>
        <div className="metric-value bad">{fmtHours(metrics.baseline_soc_mttd_hours)}</div>
      </div>
      <div className="metric-card">
        <div className="metric-label">Sentinel — MTTD</div>
        <div className="metric-value good">{metrics.platform_mttd_seconds}s</div>
      </div>
      <div className="metric-card">
        <div className="metric-label">Baseline SOC — MTTR</div>
        <div className="metric-value bad">{fmtHours(metrics.baseline_soc_mttr_hours)}</div>
      </div>
      <div className="metric-card">
        <div className="metric-label">Sentinel — MTTR</div>
        <div className="metric-value good">{metrics.platform_mttr_seconds}s</div>
      </div>
    </div>
  );
}
