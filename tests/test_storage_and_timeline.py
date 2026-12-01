"""Tests for TimescaleDB + Redis storage layer and flexible incident timeline API."""

from datetime import datetime, timedelta, timezone
import json

from fastapi.testclient import TestClient

import core.server as server
from services.storage_backend import RedisCoordinator, StorageBackend, TimeSeriesStorage


def _make_alert(alert_id: str, ts: datetime, level: int = 10, agent: str = "WIN-01") -> dict:
    return {
        "id": alert_id,
        "timestamp": ts.isoformat(),
        "rule": {"id": "100050", "level": level, "description": f"Alert {alert_id}"},
        "agent": {"id": "001", "name": agent, "ip": "10.10.10.10"},
        "data": {"srcip": "203.0.113.50"},
    }


def _make_incident(inc_id: str, first_ts: datetime, last_ts: datetime, score: int = 85, entity: str = "WIN-01") -> dict:
    return {
        "incident_id": inc_id,
        "group_id": inc_id,
        "entity": entity,
        "first_seen": first_ts.isoformat(),
        "last_seen": last_ts.isoformat(),
        "priority_score": score,
        "risk_score": score,
        "confidence_score": 82,
        "correlation_type": "entity_sequence",
        "alert_count": 3,
        "devices": [entity],
        "source_ips": ["203.0.113.50"],
        "destination_ips": ["10.10.30.10"],
        "mitre_techniques": ["T1190", "T1110"],
        "alerts": [_make_alert(f"{inc_id}-a1", first_ts, level=12, agent=entity)],
        "alert_ids": [f"{inc_id}-a1"],
        "is_correlated": True,
    }


def test_storage_graceful_fallback_when_disabled(monkeypatch):
    monkeypatch.setenv("AGENTWAZUH_STORAGE_DISABLE", "1")
    backend = StorageBackend()
    status = backend.initialize()
    assert status["timescaledb_connected"] is False
    assert status["redis_connected"] is False
    assert backend.tsdb.upsert_alerts([_make_alert("disabled-1", datetime.now(timezone.utc))]) == 0
    assert backend.tsdb.query_incidents() == []
    health = backend.health()
    assert health["mode"] == "in_memory_fallback"


def test_timescaledb_alerts_incidents_and_timeline_queries():
    tsdb = TimeSeriesStorage()
    if not tsdb.init_schema():
        raise AssertionError(f"Expected local TimescaleDB container to be running: {tsdb.last_error}")

    health = tsdb.get_health()
    assert health["connected"] is True
    assert "alerts" in health["hypertables"]
    assert "incident_timeline_samples" in health["hypertables"]

    now = datetime.now(timezone.utc)
    alerts = [
        _make_alert("test-tsdb-a1", now - timedelta(hours=2), level=12, agent="TEST-NODE-A"),
        _make_alert("test-tsdb-a2", now - timedelta(hours=40), level=8, agent="TEST-NODE-B"),
        _make_alert("test-tsdb-a3", now - timedelta(days=5), level=14, agent="TEST-NODE-C"),
    ]
    inserted = tsdb.upsert_alerts(alerts, source="pytest")
    assert inserted == 3

    recent_24h = tsdb.query_alerts(start_ts=now - timedelta(hours=24), limit=5000)
    ids_24h = {item["id"] for item in recent_24h}
    assert "test-tsdb-a1" in ids_24h
    assert "test-tsdb-a3" not in ids_24h

    inc_old = _make_incident("INC-PYTEST-OLD5D", now - timedelta(days=5, hours=1), now - timedelta(days=5), score=78, entity="TEST-WEB-01")
    inc_2d = _make_incident("INC-PYTEST-2D", now - timedelta(hours=40), now - timedelta(hours=39), score=65, entity="TEST-SRV-01")
    inc_recent = _make_incident("INC-PYTEST-NOW", now - timedelta(hours=1), now, score=92, entity="TEST-WIN-01")

    try:
        assert tsdb.upsert_incidents([inc_old, inc_2d, inc_recent], freeze=True, preserve_frozen=False) == 3

        # Frozen incident must not be overwritten when preserve_frozen=True
        mutated = dict(inc_recent, priority_score=10)
        tsdb.upsert_incidents([mutated], freeze=False, preserve_frozen=True)
        fetched = tsdb.get_incident_by_id("INC-PYTEST-NOW")
        assert fetched is not None
        assert fetched["priority_score"] == 92
        assert fetched["is_frozen"] is True

        res_24h = {g["incident_id"] for g in tsdb.query_incidents(start_ts=now - timedelta(hours=24), end_ts=now)}
        assert "INC-PYTEST-NOW" in res_24h
        assert "INC-PYTEST-2D" not in res_24h

        res_48h = {g["incident_id"] for g in tsdb.query_incidents(start_ts=now - timedelta(hours=48), end_ts=now)}
        assert {"INC-PYTEST-NOW", "INC-PYTEST-2D"}.issubset(res_48h)
        assert "INC-PYTEST-OLD5D" not in res_48h

        res_7d = {g["incident_id"] for g in tsdb.query_incidents(start_ts=now - timedelta(days=7), end_ts=now)}
        assert {"INC-PYTEST-NOW", "INC-PYTEST-2D", "INC-PYTEST-OLD5D"}.issubset(res_7d)

        filtered_search = tsdb.query_incidents(start_ts=now - timedelta(days=7), end_ts=now, search="TEST-WEB-01", min_priority=70)
        assert any(g["incident_id"] == "INC-PYTEST-OLD5D" for g in filtered_search)
        assert all(g["priority_score"] >= 70 for g in filtered_search)
    finally:
        if tsdb.pool is not None:
            with tsdb.pool.connection() as conn:
                conn.execute(
                    "DELETE FROM alerts WHERE alert_id IN ('test-tsdb-a1', 'test-tsdb-a2', 'test-tsdb-a3');"
                )
                conn.execute(
                    "DELETE FROM correlated_incidents WHERE incident_id IN ('INC-PYTEST-OLD5D', 'INC-PYTEST-2D', 'INC-PYTEST-NOW');"
                )
                conn.execute(
                    "DELETE FROM incident_timeline_samples WHERE incident_id IN ('INC-PYTEST-OLD5D', 'INC-PYTEST-2D', 'INC-PYTEST-NOW');"
                )
        tsdb.close()


def test_redis_coordinator_queue_lock_and_cache(monkeypatch):
    monkeypatch.setattr(RedisCoordinator, "POLLER_LOCK_KEY", "agentwazuh:poller_lock:pytest")
    rd = RedisCoordinator()
    assert rd.connect() is True
    health = rd.get_health()
    assert health["connected"] is True

    test_key = "agentwazuh:correlated:pytest_key"
    assert rd.set_json(test_key, {"ok": True, "count": 3}, ttl_seconds=30) is True
    assert rd.get_json(test_key) == {"ok": True, "count": 3}
    assert rd.invalidate_correlated_cache() >= 1

    msg_id = rd.enqueue_alerts([_make_alert("redis-test-1", datetime.now(timezone.utc))], source="pytest")
    assert msg_id is not None

    # Test lock acquisition and fencing against another worker id
    peer = RedisCoordinator(worker_id="pytest-peer-worker")
    assert peer.connect() is True
    try:
        assert rd.acquire_or_renew_poller_lock(ttl_seconds=15) is True
        if rd.client.get(rd.POLLER_LOCK_KEY) == rd.worker_id:
            assert peer.acquire_or_renew_poller_lock(ttl_seconds=15) is False
    finally:
        rd.release_poller_lock()
        rd.close()
        peer.close()


def test_snapshot_backfill_and_timeline_api(tmp_path, monkeypatch):
    now = datetime.now(timezone.utc)
    snap_group = _make_incident("INC-PYTEST-SNAP", now - timedelta(days=3), now - timedelta(days=3), score=88, entity="SNAP-HOST")
    (tmp_path / "INC-PYTEST-SNAP.json").write_text(
        json.dumps({"snapshot_id": "INC-PYTEST-SNAP", "created_at": now.isoformat(), "group": snap_group}),
        encoding="utf-8",
    )

    tsdb = TimeSeriesStorage()
    assert tsdb.init_schema() is True
    try:
        stats = tsdb.backfill_snapshots_from_dir(tmp_path)
        assert stats["incidents_backfilled"] >= 1
        assert tsdb.get_incident_by_id("INC-PYTEST-SNAP") is not None

        # Validate server timeline API directly via TestClient with auth override
        server.storage_backend.initialize()
        app_client = TestClient(server.app)
        server.app.dependency_overrides[server.require_authenticated_session] = lambda: "pytest-session"
        try:
            r_health = app_client.get("/api/system/storage/health")
            assert r_health.status_code == 200
            h_data = r_health.json()
            assert h_data["timescaledb"]["connected"] is True
            assert h_data["redis"]["connected"] is True

            r_7d = app_client.get("/api/wazuh/alerts/correlated", params={"range": "7d", "source": "db"})
            assert r_7d.status_code == 200
            body_7d = r_7d.json()
            assert body_7d["range"] == "7d"
            assert body_7d["window_label"] == "7 ngày"
            assert any(g["incident_id"] == "INC-PYTEST-SNAP" for g in body_7d["groups"])

            r_bad = app_client.get(
                "/api/wazuh/alerts/correlated",
                params={"range": "custom", "start_time": "2026-12-01T10:00", "end_time": "2026-11-30T10:00"},
            )
            assert r_bad.status_code == 400
        finally:
            server.app.dependency_overrides.clear()
    finally:
        if tsdb.pool is not None:
            with tsdb.pool.connection() as conn:
                conn.execute("DELETE FROM alerts WHERE alert_id = 'INC-PYTEST-SNAP-a1';")
                conn.execute("DELETE FROM correlated_incidents WHERE incident_id = 'INC-PYTEST-SNAP';")
                conn.execute("DELETE FROM incident_timeline_samples WHERE incident_id = 'INC-PYTEST-SNAP';")
        tsdb.close()


def test_overlapping_incident_deduplication_and_db_collapse():
    tsdb = TimeSeriesStorage()
    assert tsdb.init_schema() is True
    now = datetime.now(timezone.utc)
    shared_ids = [f"pytest-overlap-a-{idx}" for idx in range(20)]

    inc_frozen = {
        "incident_id": "INC-PYTEST-FROZEN",
        "group_id": "INC-PYTEST-FROZEN",
        "entity": "10.10.10.10",
        "first_seen": (now - timedelta(minutes=20)).isoformat(),
        "last_seen": (now - timedelta(minutes=2)).isoformat(),
        "priority_score": 100,
        "risk_score": 100,
        "alert_count": 20,
        "alert_ids": list(shared_ids),
        "alerts": [_make_alert(shared_ids[0], now - timedelta(minutes=20), level=12, agent="WIN-01")],
        "is_correlated": True,
    }
    # Simulated entity flip sharing 100% of alert_ids with INC-PYTEST-FROZEN
    inc_entity_flip = dict(inc_frozen, incident_id="INC-PYTEST-FLIP", group_id="INC-PYTEST-FLIP", entity="agent-WIN-01")

    # Sliding-window pair: first has 10 alerts (0..9), drifted has 10 alerts (1..10 -> 90% overlap)
    drift_ids_a = [f"pytest-drift-{idx}" for idx in range(10)]
    drift_ids_b = [f"pytest-drift-{idx}" for idx in range(1, 11)]
    inc_drift_a = {
        "incident_id": "INC-PYTEST-DRIFT-A",
        "group_id": "INC-PYTEST-DRIFT-A",
        "entity": "10.10.40.10",
        "first_seen": (now - timedelta(minutes=15)).isoformat(),
        "last_seen": (now - timedelta(minutes=5)).isoformat(),
        "priority_score": 68,
        "risk_score": 68,
        "alert_count": 10,
        "alert_ids": drift_ids_a,
        "alerts": [_make_alert(drift_ids_a[0], now - timedelta(minutes=15), level=8, agent="wazuh")],
        "is_correlated": True,
    }
    inc_drift_b = {
        "incident_id": "INC-PYTEST-DRIFT-B",
        "group_id": "INC-PYTEST-DRIFT-B",
        "entity": "10.10.40.10",
        "first_seen": (now - timedelta(minutes=14)).isoformat(),
        "last_seen": (now - timedelta(minutes=1)).isoformat(),
        "priority_score": 68,
        "risk_score": 68,
        "alert_count": 11,
        "alert_ids": drift_ids_b,
        "alerts": [_make_alert(drift_ids_b[0], now - timedelta(minutes=14), level=8, agent="wazuh")],
        "is_correlated": True,
    }

    try:
        # Freeze first, then upsert entity-flip live copy: must NOT create INC-PYTEST-FLIP row
        tsdb.upsert_incidents([inc_frozen], freeze=True, preserve_frozen=False)
        tsdb.upsert_incidents([inc_entity_flip], freeze=False, preserve_frozen=True)
        assert tsdb.get_incident_by_id("INC-PYTEST-FLIP") is None

        # Non-frozen sliding-window drift: A inserted first, B collapses onto canonical A
        tsdb.upsert_incidents([inc_drift_a], freeze=False, preserve_frozen=True)
        tsdb.upsert_incidents([inc_drift_b], freeze=False, preserve_frozen=True)
        assert tsdb.get_incident_by_id("INC-PYTEST-DRIFT-B") is None
        kept_a = tsdb.get_incident_by_id("INC-PYTEST-DRIFT-A")
        assert kept_a is not None
        assert kept_a["alert_count"] == 11

        # In-memory deduplication collapses overlaps while keeping distinct groups intact
        frozen_tagged = dict(inc_frozen, is_frozen=True)
        deduped = server._deduplicate_overlapping_incidents(
            [inc_entity_flip, frozen_tagged, inc_drift_a, inc_drift_b]
        )
        deduped_ids = [g["incident_id"] for g in deduped]
        assert len(deduped_ids) == 2
        assert "INC-PYTEST-FROZEN" in deduped_ids
        assert "INC-PYTEST-DRIFT-B" in deduped_ids
    finally:
        if tsdb.pool is not None:
            with tsdb.pool.connection() as conn:
                conn.execute(
                    "DELETE FROM correlated_incidents WHERE incident_id IN ('INC-PYTEST-FROZEN','INC-PYTEST-FLIP','INC-PYTEST-DRIFT-A','INC-PYTEST-DRIFT-B');"
                )
                conn.execute(
                    "DELETE FROM incident_timeline_samples WHERE incident_id IN ('INC-PYTEST-FROZEN','INC-PYTEST-FLIP','INC-PYTEST-DRIFT-A','INC-PYTEST-DRIFT-B');"
                )
        tsdb.close()
