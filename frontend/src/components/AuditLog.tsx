import { PendingAction } from "../api";

export default function AuditLog({ log }: { log: PendingAction[] }) {
  const reversed = [...log].reverse();

  return (
    <div className="panel">
      <div className="panel-header">
        <span className="panel-title">Audit Trail</span>
        <span className="mono" style={{ fontSize: 11, color: "var(--text-muted)" }}>
          {log.length} entries
        </span>
      </div>
      <div className="panel-body" style={{ maxHeight: 260 }}>
        {reversed.length === 0 && <div className="empty-state">No actions logged yet.</div>}
        {reversed.map((r, i) => (
          <div className="audit-row" key={`${r.id}-${i}`}>
            <span className="who">
              {r.entity} · {r.action}
            </span>
            <span>{r.status}</span>
          </div>
        ))}
      </div>
    </div>
  );
}
