"""Tests for progressive correlation trace building, smart edge pruning, and summary queries."""
from __future__ import annotations

import os
from datetime import datetime, timedelta, timezone

from services.correlation_trace import (
    DEFAULT_INITIAL_NODES,
    _prune_edges_smart,
    build_correlation_trace,
)
from services.storage_backend import StorageBackend


def _make_synthetic_group(count: int = 30) -> dict:
    base = datetime(2026, 12, 20, 10, 0, 0, tzinfo=timezone.utc)
    alerts = []
    for i in range(count):
        ts = (base + timedelta(seconds=i * 15)).isoformat()
        alerts.append({
            "id": f"evt-{i}",
            "timestamp": ts,
            "rule": {
                "id": "92217",
                "level": 6 if i % 7 else 10,
                "description": f"Synthetic alert #{i}",
            },
            "agent": {"id": "009", "name": "WIN-01"},
            "data": {"srcip": "203.0.113.10"},
            "full_log": f"Alert {i} from 203.0.113.10 on WIN-01",
            "occurrence_count": 1,
        })
    return {
        "incident_id": "INC-TESTTRACE1",
        "group_id": "INC-TESTTRACE1",
        "priority_score": 78,
        "confidence_score": 82,
        "correlation_confidence": 0.85,
        "correlation_reason": "shared_agent",
        "alerts": alerts,
        "alert_count": count,
        "involved_alerts": count,
        "breakdown": {
            "base_severity_score": 30,
            "mitre_tactics_score": 0,
            "occurrence_frequency_score": 4,
            "asset_criticality_score": 2,
            "correlation_confidence_score": 8,
            "kill_chain_stage_bonus": 0,
        },
    }


def test_build_correlation_trace_progressive_defaults():
    group = _make_synthetic_group(30)
    tr = build_correlation_trace(group, {}, {})

    assert tr["loaded_nodes"] == DEFAULT_INITIAL_NODES == 12
    assert len(tr["nodes"]) == 12
    assert tr["total_alerts"] == 30
    assert tr["max_loadable_nodes"] == 30
    assert tr["has_more"] is True
    assert tr["edge_mode"] == "smart"
    assert tr["score_components"] == []
    assert tr["displayed_edges"] == len(tr["edges"])
    assert tr["total_edges"] >= tr["displayed_edges"]


def test_build_correlation_trace_expand_and_full_edges():
    group = _make_synthetic_group(30)
    tr_smart = build_correlation_trace(group, {}, {}, max_nodes=30, edge_mode="smart")
    tr_all = build_correlation_trace(group, {}, {}, max_nodes=30, edge_mode="all", include_score_components=True)

    assert tr_smart["loaded_nodes"] == 30
    assert tr_smart["has_more"] is False
    assert tr_all["loaded_nodes"] == 30
    assert tr_all["displayed_edges"] == tr_all["total_edges"]
    assert tr_smart["displayed_edges"] < tr_all["displayed_edges"]
    assert len(tr_all["score_components"]) == 6


def test_prune_edges_smart_keeps_strong_and_temporal_backbone():
    # Complete graph on 10 nodes with weak weight 0.5, plus one strong edge (0, 8)
    edges = []
    for i in range(10):
        for j in range(i + 1, 10):
            edges.append({
                "from": i,
                "to": j,
                "weight": 0.92 if (i, j) == (0, 8) else 0.5,
                "reasons": ["shared_agent"],
                "shared_entities": ["agent-id:009"],
            })

    pruned = _prune_edges_smart(edges, 10, top_k=2)
    pairs = {(e["from"], e["to"]) for e in pruned}

    assert len(pruned) < len(edges)
    # Strong edge must survive
    assert (0, 8) in pairs
    # Sequential temporal chain must survive
    for i in range(9):
        assert (i, i + 1) in pairs


def test_query_incident_summaries_disabled_fallback(monkeypatch):
    monkeypatch.setenv("AGENTWAZUH_STORAGE_DISABLE", "1")
    sb = StorageBackend()
    assert sb.tsdb.query_incident_summaries() == []
