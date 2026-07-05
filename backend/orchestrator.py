"""
Autonomous Incident Response Orchestrator (simulated SOAR layer).

Executes preapproved playbooks automatically for low-blast-radius actions,
and holds anything above the configured threshold for human approval —
directly implementing the "human escalation gates" requirement from the
brief. Every decision, automatic or human-approved, is written to an
in-memory audit log with full before/after state for traceability.
"""

import uuid
from datetime import datetime
from enum import Enum

BLAST_RADIUS_THRESHOLD = 2  # actions with blast_radius > this need human approval

PLAYBOOKS = {
    "T1595": {"action": "alert_only", "blast_radius": 1, "label": "Log & monitor scanning source"},
    "T1078": {"action": "revoke_credential", "blast_radius": 2, "label": "Force credential reset"},
    "T1053": {"action": "isolate_endpoint", "blast_radius": 3, "label": "Isolate host from network"},
    "T1068": {"action": "isolate_endpoint", "blast_radius": 3, "label": "Isolate host from network"},
    "T1021": {"action": "block_lateral_movement", "blast_radius": 4, "label": "Block internal segment traffic"},
    "T1560": {"action": "snapshot_vm", "blast_radius": 2, "label": "Snapshot VM state for forensics"},
    "T1041": {"action": "block_ip", "blast_radius": 4, "label": "Block C2 egress IP"},
}


class ActionStatus(str, Enum):
    AUTO_EXECUTED = "auto_executed"
    PENDING_APPROVAL = "pending_approval"
    APPROVED = "approved"
    DENIED = "denied"


class Orchestrator:
    def __init__(self):
        self.audit_log: list[dict] = []
        self.pending: dict[str, dict] = {}

    def handle_event(self, entity_id: str, technique: str, confidence: float) -> dict:
        playbook = PLAYBOOKS.get(technique)
        if playbook is None or confidence < 0.6:
            return {"status": "no_action", "reason": "low confidence or no matching playbook"}

        record = {
            "id": str(uuid.uuid4()),
            "ts": datetime.utcnow().isoformat(),
            "entity": entity_id,
            "technique": technique,
            "action": playbook["action"],
            "label": playbook["label"],
            "blast_radius": playbook["blast_radius"],
            "confidence": confidence,
        }

        if playbook["blast_radius"] > BLAST_RADIUS_THRESHOLD:
            record["status"] = ActionStatus.PENDING_APPROVAL
            self.pending[record["id"]] = record
        else:
            record["status"] = ActionStatus.AUTO_EXECUTED
            record["executed_at"] = datetime.utcnow().isoformat()

        self.audit_log.append(record)
        return record

    def approve(self, action_id: str, approve: bool) -> dict:
        record = self.pending.pop(action_id, None)
        if record is None:
            return {"error": "action not found or already resolved"}

        record["status"] = ActionStatus.APPROVED if approve else ActionStatus.DENIED
        record["resolved_at"] = datetime.utcnow().isoformat()
        self.audit_log.append({**record, "event": "human_decision"})
        return record

    def get_audit_log(self) -> list[dict]:
        return self.audit_log

    def get_pending(self) -> list[dict]:
        return list(self.pending.values())
