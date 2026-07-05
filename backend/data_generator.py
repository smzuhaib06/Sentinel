"""
Synthetic telemetry generator.

Simulates the kind of event stream a real SOC would ingest from endpoints,
auth logs, and network flow data. Produces mostly "normal" behavior with
occasional injected attack sequences that follow a realistic low-and-slow
APT progression (recon -> initial access -> persistence -> lateral movement
-> exfiltration), so the anomaly engine and attribution agent have something
meaningful to detect.
"""

import random
import uuid
from datetime import datetime, timedelta

USERS = [f"user{i:03d}" for i in range(1, 41)]
DEVICES = [f"host-{i:03d}" for i in range(1, 26)]
SEGMENTS = ["finance-vlan", "hr-vlan", "public-web", "db-tier", "admin-vlan"]

# A realistic attack chain used to inject correlated anomalies over time.
# Each stage maps to a MITRE ATT&CK technique ID (used later by attribution_agent).
ATTACK_CHAIN = [
    {"stage": "recon", "technique": "T1595", "desc": "Active scanning of internal subnet"},
    {"stage": "initial_access", "technique": "T1078", "desc": "Login using valid but dormant credentials"},
    {"stage": "persistence", "technique": "T1053", "desc": "Scheduled task created for re-entry"},
    {"stage": "privilege_escalation", "technique": "T1068", "desc": "Exploitation for privilege escalation"},
    {"stage": "lateral_movement", "technique": "T1021", "desc": "Remote services used to move to db-tier"},
    {"stage": "collection", "technique": "T1560", "desc": "Data staged and archived"},
    {"stage": "exfiltration", "technique": "T1041", "desc": "Data exfiltrated over C2 channel"},
]


def _normal_event(ts: datetime) -> dict:
    user = random.choice(USERS)
    return {
        "id": str(uuid.uuid4()),
        "ts": ts.isoformat(),
        "user": user,
        "device": random.choice(DEVICES),
        "segment": random.choice(SEGMENTS[:3]),  # normal users rarely touch admin/db tiers
        "action": random.choice(["login", "file_read", "http_request", "vpn_connect", "print"]),
        "bytes_transferred": random.randint(500, 20000),
        "login_hour": ts.hour,
        "failed_auth_count": 0,
        "is_attack_injected": False,
        "technique": None,
    }


def generate_baseline_stream(n: int = 2000, start: datetime | None = None) -> list[dict]:
    """Generate n normal events used to build behavioral baselines."""
    start = start or datetime.utcnow() - timedelta(days=14)
    events = []
    for i in range(n):
        ts = start + timedelta(minutes=i * random.uniform(0.5, 3))
        events.append(_normal_event(ts))
    return events


def generate_attack_scenario(attacker_user: str = "user013", start: datetime | None = None) -> list[dict]:
    """
    Generate a realistic low-and-slow attack sequence spread across several
    simulated hours, interleaved with normal noise, mimicking how a real APT
    avoids bursty/obvious behavior.
    """
    start = start or datetime.utcnow()
    events = []
    for i, stage in enumerate(ATTACK_CHAIN):
        ts = start + timedelta(hours=i * random.uniform(2, 6))  # slow cadence
        events.append({
            "id": str(uuid.uuid4()),
            "ts": ts.isoformat(),
            "user": attacker_user,
            "device": "host-013",
            "segment": "admin-vlan" if stage["stage"] in ("privilege_escalation", "lateral_movement") else "db-tier",
            "action": stage["stage"],
            "bytes_transferred": random.randint(50000, 500000) if stage["stage"] == "exfiltration" else random.randint(1000, 5000),
            "login_hour": (start.hour + i * 3) % 24,
            "failed_auth_count": random.randint(0, 4),
            "is_attack_injected": True,
            "technique": stage["technique"],
            "stage_desc": stage["desc"],
        })
    return events


def generate_live_batch(batch_size: int = 20, inject_attack_probability: float = 0.05) -> list[dict]:
    """Used by the /stream endpoint to simulate a live SOC feed."""
    now = datetime.utcnow()
    events = [_normal_event(now + timedelta(seconds=i)) for i in range(batch_size)]
    if random.random() < inject_attack_probability:
        events += generate_attack_scenario(start=now)
    random.shuffle(events)
    return events
