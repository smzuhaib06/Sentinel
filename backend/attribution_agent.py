"""
APT Campaign Attribution & Prediction Agent.

Two-layer design:
1. Deterministic mapping: flagged events already carry a `technique` field
   when injected by the synthetic attack generator (in a real system this
   layer would be a rule/ML classifier over raw telemetry -> technique).
2. LLM reasoning layer: given the technique sequence observed for an
   entity, ask Claude to produce a human-readable campaign hypothesis and
   recommended defensive action. This is what a SOC analyst actually needs
   to act fast, not just a technique ID.

Falls back to a template-based explanation if no API key is configured, so
the demo still works offline.
"""

import os
from mitre_data import TECHNIQUES, build_attack_graph, predict_next_techniques

try:
    import anthropic
    _client = anthropic.Anthropic() if os.getenv("ANTHROPIC_API_KEY") else None
except ImportError:
    _client = None

GRAPH = build_attack_graph()


def attribute_and_predict(entity_id: str, technique_sequence: list[str]) -> dict:
    """technique_sequence = ordered list of MITRE technique IDs observed for
    this user/device, most recent last."""
    if not technique_sequence:
        return {"entity": entity_id, "campaign_hypothesis": None, "predicted_next": []}

    last_technique = technique_sequence[-1]
    predicted_next = predict_next_techniques(last_technique, GRAPH)

    reasoning = _generate_reasoning(entity_id, technique_sequence, predicted_next)

    return {
        "entity": entity_id,
        "observed_chain": [
            {"technique": t, **TECHNIQUES.get(t, {"name": "Unknown", "tactic": "Unknown"})}
            for t in technique_sequence
        ],
        "predicted_next": predicted_next,
        "campaign_hypothesis": reasoning,
    }


def _generate_reasoning(entity_id: str, sequence: list[str], predicted_next: list[dict]) -> str:
    tactic_chain = " -> ".join(
        TECHNIQUES.get(t, {}).get("tactic", t) for t in sequence
    )

    if _client is None:
        # Offline fallback — still demo-able without an API key.
        next_names = ", ".join(p["name"] for p in predicted_next) or "no further stage modeled"
        return (
            f"Entity {entity_id} shows a progression consistent with a staged intrusion: "
            f"{tactic_chain}. Likely next stage(s): {next_names}. "
            f"Recommend containment before the predicted next stage executes."
        )

    prompt = (
        "You are a SOC analyst assistant. An entity has triggered this ATT&CK "
        f"tactic sequence: {tactic_chain}. Predicted next techniques: "
        f"{[p['name'] for p in predicted_next]}. "
        "In 2-3 sentences, state a campaign hypothesis and one concrete "
        "recommended containment action. Be concise and operational."
    )
    response = _client.messages.create(
        model="claude-sonnet-4-6",
        max_tokens=200,
        messages=[{"role": "user", "content": prompt}],
    )
    return "".join(block.text for block in response.content if block.type == "text")
