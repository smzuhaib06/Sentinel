import { PendingAction, api } from "../api";

export default function PendingApprovals({
  pending,
  onResolved,
}: {
  pending: PendingAction[];
  onResolved: () => void;
}) {
  async function decide(id: string, approve: boolean) {
    await api.decide(id, approve);
    onResolved();
  }

  return (
    <div className="panel">
      <div className="panel-header">
        <span className="panel-title">Pending Human Approval</span>
        <span className="mono" style={{ fontSize: 11, color: "var(--accent-amber)" }}>
          {pending.length} awaiting
        </span>
      </div>
      <div className="panel-body">
        {pending.length === 0 && (
          <div className="empty-state">No high-blast-radius actions awaiting approval.</div>
        )}
        {pending.map((p) => (
          <div className="approval-row" key={p.id}>
            <div className="approval-meta">
              {p.entity} · {p.technique} · blast radius {p.blast_radius} · confidence{" "}
              {(p.confidence * 100).toFixed(0)}%
            </div>
            <div className="approval-label">{p.label}</div>
            <div className="approval-actions">
              <button className="approve" onClick={() => decide(p.id, true)}>
                Approve
              </button>
              <button className="deny" onClick={() => decide(p.id, false)}>
                Deny
              </button>
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}
