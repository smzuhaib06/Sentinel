"""
Lightweight MITRE ATT&CK reference data.

For a hackathon timeframe, a full STIX bundle import is unnecessary — this
covers the techniques used by our synthetic attack chain, structured as a
graph so the attribution agent can reason about "what usually comes next."
In a production build, this would be swapped for the live MITRE ATT&CK
STIX/TAXII feed (https://github.com/mitre/cti).
"""

import networkx as nx

TECHNIQUES = {
    "T1595": {"name": "Active Scanning", "tactic": "Reconnaissance"},
    "T1078": {"name": "Valid Accounts", "tactic": "Initial Access"},
    "T1053": {"name": "Scheduled Task/Job", "tactic": "Persistence"},
    "T1068": {"name": "Exploitation for Privilege Escalation", "tactic": "Privilege Escalation"},
    "T1021": {"name": "Remote Services", "tactic": "Lateral Movement"},
    "T1560": {"name": "Archive Collected Data", "tactic": "Collection"},
    "T1041": {"name": "Exfiltration Over C2 Channel", "tactic": "Exfiltration"},
}

# Directed edges = observed real-world progression likelihood (simplified).
PROGRESSION_EDGES = [
    ("T1595", "T1078"),
    ("T1078", "T1053"),
    ("T1078", "T1068"),
    ("T1053", "T1068"),
    ("T1068", "T1021"),
    ("T1021", "T1560"),
    ("T1560", "T1041"),
]


def build_attack_graph() -> nx.DiGraph:
    g = nx.DiGraph()
    for tid, meta in TECHNIQUES.items():
        g.add_node(tid, **meta)
    g.add_edges_from(PROGRESSION_EDGES)
    return g


def predict_next_techniques(current_technique: str, graph: nx.DiGraph, top_k: int = 3) -> list[dict]:
    """Given the last observed technique, suggest likely next moves — this is
    the 'prediction' half of the APT Attribution & Prediction Agent."""
    if current_technique not in graph:
        return []
    successors = list(graph.successors(current_technique))
    return [
        {"technique": tid, **graph.nodes[tid]}
        for tid in successors[:top_k]
    ]
