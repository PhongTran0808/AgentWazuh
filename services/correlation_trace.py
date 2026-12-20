"""Correlation trace builder.

Turns one incident group into a traceable structure for the /correlation-graph page:
raw log -> extracted entity tokens -> dedup SHA-256 fingerprint -> weighted edges ->
step-by-step Priority Score growth. Pure read-only; reuses the exact functions of the
correlation engine so the numbers shown are the numbers the engine really used.
"""
from __future__ import annotations

import copy
from typing import Any, Dict, List

from services import correlation_engine as ce

MAX_NODES = 80
DEFAULT_INITIAL_NODES = 12
SMART_EDGE_TOP_K = 4
MAX_SCORE_STEPS = 12
LOG_PREVIEW_CHARS = 900

# Weights W1..W6 of score_priority(): (key in breakdown, label, max points)
SCORE_COMPONENTS = [
    ("base_severity_score", "W1 · Mức nghiêm trọng cao nhất", 45),
    ("mitre_tactics_score", "W2 · Độ phủ MITRE ATT&CK", 15),
    ("occurrence_frequency_score", "W3 · Tần suất lặp (log10)", 10),
    ("asset_criticality_score", "W4 · Mức trọng yếu tài sản", 10),
    ("correlation_confidence_score", "W5 · Độ phủ bằng chứng tương quan", 10),
    ("kill_chain_stage_bonus", "W6 · Giai đoạn Kill-Chain", 10),
]


def _log_text(alert: Dict[str, Any]) -> str:
    text = alert.get("full_log")
    if not text:
        data = alert.get("data")
        text = str(data) if data else str(alert.get("rule", {}).get("description", ""))
    text = str(text)
    return text if len(text) <= LOG_PREVIEW_CHARS else text[:LOG_PREVIEW_CHARS] + " …"


def _prefix_group(group: Dict[str, Any], alerts: List[Dict[str, Any]], k: int) -> Dict[str, Any]:
    sub = alerts[:k]
    clone = copy.copy(group)
    clone["alerts"] = sub
    clone["alert_count"] = sum(int(a.get("occurrence_count", 1) or 1) for a in sub)
    clone["devices"] = sorted({ce._device_display_name(a) for a in sub} - {""})
    clone["correlation_confidence"] = 0 if k == 1 else group.get("correlation_confidence", 0)
    clone.pop("mitre_techniques", None)
    clone.pop("mitre_tactics", None)
    return clone


def _prune_edges_smart(
    edges: List[Dict[str, Any]],
    num_nodes: int,
    top_k: int = SMART_EDGE_TOP_K,
) -> List[Dict[str, Any]]:
    """Keep strong edges, temporal chain links, and top-K strongest neighbors per node."""
    if not edges:
        return []
    kept: Dict[tuple[int, int], Dict[str, Any]] = {}
    adjacency: List[List[Dict[str, Any]]] = [[] for _ in range(num_nodes)]

    for edge in edges:
        u, v = edge["from"], edge["to"]
        key = (u, v) if u < v else (v, u)
        if edge["weight"] > 0.501 or abs(u - v) == 1:
            kept[key] = edge
        if 0 <= u < num_nodes:
            adjacency[u].append(edge)
        if 0 <= v < num_nodes:
            adjacency[v].append(edge)

    for u in range(num_nodes):
        ranked = sorted(
            adjacency[u],
            key=lambda e: (-e["weight"], abs(e["from"] - e["to"]), e["from"], e["to"]),
        )
        for edge in ranked[:top_k]:
            u0, v0 = edge["from"], edge["to"]
            key = (u0, v0) if u0 < v0 else (v0, u0)
            kept[key] = edge

    return sorted(
        kept.values(),
        key=lambda e: (-e["weight"], abs(e["from"] - e["to"]), e["from"], e["to"]),
    )


def build_correlation_trace(
    group: Dict[str, Any],
    mitre_map: Dict[str, Any],
    asset_criticality: Dict[str, Any],
    time_window_sec: float = 300.0,
    max_nodes: int = DEFAULT_INITIAL_NODES,
    edge_mode: str = "smart",
    include_score_components: bool = False,
) -> Dict[str, Any]:
    all_alerts = sorted(group.get("alerts") or [], key=ce._alert_start_epoch)
    total_alerts = len(all_alerts)
    effective_limit = max(2, min(int(max_nodes or DEFAULT_INITIAL_NODES), MAX_NODES))
    alerts = all_alerts[:effective_limit]
    feats = [ce._precompute_edge_features(a) for a in alerts]
    ents = [ce.extract_alert_entities(a) for a in alerts]

    nodes: List[Dict[str, Any]] = []
    for idx, alert in enumerate(alerts):
        rule = alert.get("rule") or {}
        fingerprint = ce._dedup_fingerprint(alert)
        nodes.append({
            "index": idx,
            "id": (alert.get("evidence_ids") or [alert.get("id")])[0],
            "time": alert.get("timestamp"),
            "rule_id": str(rule.get("id", "")),
            "level": int(rule.get("level", 0) or 0),
            "description": str(rule.get("description", "")),
            "device": ce._device_display_name(alert),
            "occurrence_count": int(alert.get("occurrence_count", 1) or 1),
            "full_log": _log_text(alert),
            "entities": sorted(feats[idx]["entities"]),
            "fingerprint": fingerprint,
        })

    all_edges: List[Dict[str, Any]] = []
    for i in range(len(alerts)):
        for j in range(i + 1, len(alerts)):
            if feats[i]["lifecycle"] or feats[j]["lifecycle"]:
                continue
            try:
                reasons = ce._edge_reasons(alerts[i], alerts[j], 0.0, feat1=feats[i], feat2=feats[j])
                if not reasons:
                    continue
                weight, parts = ce.compute_correlation_weight(ents[i], ents[j], time_window_sec, 0.0)
            except Exception:
                continue
            all_edges.append({
                "from": i,
                "to": j,
                "weight": max(weight, 0.5),
                "reasons": sorted(set(reasons) | {p.split(":")[0] for p in parts}),
                "shared_entities": sorted(feats[i]["entities"] & feats[j]["entities"]),
            })

    mode = edge_mode if edge_mode in ("smart", "all") else "smart"
    edges = _prune_edges_smart(all_edges, len(alerts)) if mode == "smart" else all_edges

    # Priority Score growth: recompute the real score on the first k alerts (k = 1..n)
    n = len(alerts)
    ks = list(range(1, n + 1))
    if len(ks) > MAX_SCORE_STEPS:
        stride = (n - 1) / (MAX_SCORE_STEPS - 1)
        ks = sorted({1 + round(i * stride) for i in range(MAX_SCORE_STEPS)})
    steps = []
    for k in ks:
        try:
            result = ce.score_priority(_prefix_group(group, alerts, k), mitre_map, asset_criticality)
            steps.append({"k": k, "node_index": k - 1, "score": result["score"]})
        except Exception:
            continue

    breakdown = group.get("breakdown") or {}
    components = (
        [
            {"label": label, "value": float(breakdown.get(key, 0) or 0), "max": mx}
            for key, label, mx in SCORE_COMPONENTS
        ]
        if include_score_components
        else []
    )
    max_loadable = min(total_alerts, MAX_NODES)

    return {
        "incident_id": group.get("incident_id"),
        "priority_score": group.get("priority_score", group.get("risk_score", 0)),
        "evidence_coverage": group.get("confidence_score"),
        "correlation_reason": group.get("correlation_reason"),
        "time_window_sec": time_window_sec,
        "nodes": nodes,
        "edges": edges,
        "total_alerts": total_alerts,
        "loaded_nodes": len(nodes),
        "max_loadable_nodes": max_loadable,
        "has_more": len(nodes) < max_loadable,
        "total_edges": len(all_edges),
        "displayed_edges": len(edges),
        "edge_mode": mode,
        "score_steps": steps,
        "score_components": components,
        "max_rule_level": breakdown.get("max_rule_level"),
        "mitre_techniques": breakdown.get("mitre_techniques_found", []),
    }
