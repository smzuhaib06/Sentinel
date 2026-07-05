const BASE_URL = "http://localhost:8000";

export interface TelemetryEvent {
  id: string;
  ts: string;
  user: string;
  device: string;
  segment: string;
  action: string;
  anomaly_score: number;
  flagged: boolean;
  top_features: string[];
  technique?: string | null;
  attribution?: {
    entity: string;
    observed_chain: { technique: string; name: string; tactic: string }[];
    predicted_next: { technique: string; name: string; tactic: string }[];
    campaign_hypothesis: string;
  };
  orchestrator_action?: {
    id?: string;
    status: string;
    action?: string;
    label?: string;
    blast_radius?: number;
  };
}

export interface PendingAction {
  id: string;
  ts: string;
  entity: string;
  technique: string;
  action: string;
  label: string;
  blast_radius: number;
  confidence: number;
  status: string;
}

export interface Metrics {
  baseline_soc_mttd_hours: number;
  platform_mttd_seconds: number;
  baseline_soc_mttr_hours: number;
  platform_mttr_seconds: number;
  note: string;
}

async function j<T>(res: Response): Promise<T> {
  if (!res.ok) throw new Error(`Request failed: ${res.status}`);
  return res.json();
}

export const api = {
  health: () => fetch(`${BASE_URL}/health`).then((r) => j<{ status: string; baseline_fitted: boolean }>(r)),
  tick: () => fetch(`${BASE_URL}/stream/tick`, { method: "POST" }).then((r) => j<{ events: TelemetryEvent[] }>(r)),
  pending: () => fetch(`${BASE_URL}/orchestrator/pending`).then((r) => j<PendingAction[]>(r)),
  auditLog: () => fetch(`${BASE_URL}/orchestrator/audit-log`).then((r) => j<PendingAction[]>(r)),
  decide: (actionId: string, approve: boolean) =>
    fetch(`${BASE_URL}/orchestrator/decision/${actionId}?approve=${approve}`, { method: "POST" }).then((r) => j(r)),
  metrics: () => fetch(`${BASE_URL}/metrics/mttd-comparison`).then((r) => j<Metrics>(r)),
};
