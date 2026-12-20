"""PostgreSQL / TimescaleDB + Redis storage & coordination backend for AgentWazuh.

Provides:
1. Long-term time-series storage of Wazuh alerts in a TimescaleDB hypertable.
2. Relational + time-indexed archival of correlated incident groups & snapshots.
3. Redis Streams ingest queue, Redis Pub/Sub cross-worker SSE broadcast,
   distributed poller leader election, and shared hot caches.
4. Graceful no-op fallback when disabled (e.g. unit tests) or temporarily offline.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import os
import re
import socket
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Awaitable, Callable, Dict, List, Optional, Tuple

logger = logging.getLogger("AgentWazuh.Storage")

try:
    from psycopg.types.json import Jsonb
    from psycopg_pool import ConnectionPool
    PSYCOPG_AVAILABLE = True
except ImportError:
    Jsonb = None  # type: ignore
    ConnectionPool = None  # type: ignore
    PSYCOPG_AVAILABLE = False

try:
    import redis
    import redis.asyncio as aioredis
    REDIS_AVAILABLE = True
except ImportError:
    redis = None  # type: ignore
    aioredis = None  # type: ignore
    REDIS_AVAILABLE = False


DEFAULT_TIMESCALE_DSN = "postgresql://agentwazuh:agentwazuh_tsdb@127.0.0.1:5432/agentwazuh"
DEFAULT_REDIS_URL = "redis://127.0.0.1:6379/0"


def _is_storage_disabled() -> bool:
    return os.getenv("AGENTWAZUH_STORAGE_DISABLE", "").strip().lower() in {"1", "true", "yes", "on"}


def parse_timestamp(value: Any, fallback: Optional[datetime] = None) -> Optional[datetime]:
    """Parse ISO-8601 strings (including +0000), epoch seconds, or epoch ms into UTC datetime."""
    if value is None or value == "":
        return fallback
    if isinstance(value, datetime):
        return value.astimezone(timezone.utc) if value.tzinfo else value.replace(tzinfo=timezone.utc)
    if isinstance(value, (int, float)):
        try:
            ts = float(value)
            if ts > 1e11:
                ts /= 1000.0
            return datetime.fromtimestamp(ts, tz=timezone.utc)
        except (ValueError, OSError, OverflowError):
            return fallback

    raw = str(value).strip()
    if not raw:
        return fallback
    if re.fullmatch(r"-?\d+(?:\.\d+)?", raw):
        try:
            ts = float(raw)
            if ts > 1e11:
                ts /= 1000.0
            return datetime.fromtimestamp(ts, tz=timezone.utc)
        except (ValueError, OSError, OverflowError):
            return fallback

    normalized = re.sub(r"([+-]\d{2})(\d{2})$", r"\1:\2", raw)
    if normalized.endswith("Z"):
        normalized = normalized[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(normalized)
        return dt.astimezone(timezone.utc) if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return fallback


def _safe_alert_id(alert: Dict[str, Any]) -> str:
    if alert.get("id") is not None and str(alert.get("id")).strip():
        return str(alert["id"]).strip()
    raw = json.dumps(alert, sort_keys=True, ensure_ascii=False, default=str)
    return f"gen_{hashlib.sha256(raw.encode('utf-8')).hexdigest()[:24]}"


def extract_incident_alert_ids(group: Dict[str, Any]) -> List[str]:
    """Extract canonical deduplicated alert IDs (including evidence_ids) for an incident."""
    if not isinstance(group, dict):
        return []
    seen: set[str] = set()
    ordered: List[str] = []
    for raw_val in group.get("alert_ids") or []:
        if raw_val:
            val = str(raw_val).strip()
            if val and val not in seen:
                seen.add(val)
                ordered.append(val)
    for alert in group.get("alerts") or []:
        if not isinstance(alert, dict):
            continue
        for raw_val in [alert.get("id"), *(alert.get("evidence_ids") or [])]:
            if raw_val:
                val = str(raw_val).strip()
                if val and val not in seen:
                    seen.add(val)
                    ordered.append(val)
    return ordered


def incidents_overlap(ids_a: set[str], ids_b: set[str], threshold: float = 0.40) -> bool:
    """Return True when two incidents share >= threshold of the smaller alert ID set."""
    if not ids_a or not ids_b:
        return False
    shared = len(ids_a & ids_b)
    if shared == 0:
        return False
    return (shared / min(len(ids_a), len(ids_b))) >= threshold


def _extract_ip_candidates(alert: Dict[str, Any]) -> Tuple[Optional[str], Optional[str]]:
    data = alert.get("data") or {}
    if not isinstance(data, dict):
        data = {}
    src = (
        data.get("srcip")
        or data.get("src_ip")
        or (data.get("source") or {}).get("ip")
        or None
    )
    dst = (
        data.get("dstip")
        or data.get("dst_ip")
        or (data.get("destination") or {}).get("ip")
        or None
    )
    return (str(src).strip() if src else None, str(dst).strip() if dst else None)


def _extract_mitre_ids(alert: Dict[str, Any]) -> List[str]:
    rule = alert.get("rule") or {}
    if not isinstance(rule, dict):
        return []
    mitre = rule.get("mitre") or {}
    if not isinstance(mitre, dict):
        return []
    ids = mitre.get("id") or []
    if isinstance(ids, str):
        return [ids]
    if isinstance(ids, list):
        return [str(x) for x in ids if x]
    return []


def _extract_incident_bounds(group: Dict[str, Any]) -> Tuple[datetime, datetime]:
    """Derive first_seen / last_seen UTC datetimes from group metadata or embedded alerts."""
    timestamps: List[datetime] = []
    time_span = group.get("time_span") or {}
    for candidate in (
        group.get("first_seen"),
        group.get("last_seen"),
        time_span.get("start"),
        time_span.get("end"),
        group.get("snapshot_created_at"),
    ):
        dt = parse_timestamp(candidate)
        if dt:
            timestamps.append(dt)

    for alert in group.get("alerts") or []:
        if not isinstance(alert, dict):
            continue
        dt = parse_timestamp(alert.get("@timestamp") or alert.get("timestamp"))
        if dt:
            timestamps.append(dt)

    if not timestamps:
        now = datetime.now(timezone.utc)
        return now, now
    return min(timestamps), max(timestamps)


class TimeSeriesStorage:
    """PostgreSQL + TimescaleDB storage engine for Wazuh alerts and correlated incidents."""

    def __init__(self, dsn: Optional[str] = None):
        self.dsn = dsn or os.getenv("TIMESCALE_DSN") or os.getenv("DATABASE_URL") or DEFAULT_TIMESCALE_DSN
        self.pool: Optional[Any] = None
        self.connected: bool = False
        self.last_error: Optional[str] = None
        self._schema_ready: bool = False

    def connect(self) -> bool:
        if _is_storage_disabled():
            self.connected = False
            self.last_error = "Disabled via AGENTWAZUH_STORAGE_DISABLE"
            return False
        if not PSYCOPG_AVAILABLE:
            self.connected = False
            self.last_error = "psycopg/psycopg_pool not installed"
            return False
        if self.connected and self.pool is not None:
            return True
        try:
            self.pool = ConnectionPool(
                conninfo=self.dsn,
                min_size=1,
                max_size=10,
                kwargs={"autocommit": True, "connect_timeout": 4},
                open=True,
            )
            with self.pool.connection() as conn:
                conn.execute("SELECT 1;")
            self.connected = True
            self.last_error = None
            return True
        except Exception as exc:
            self.connected = False
            self.last_error = str(exc)
            if self.pool is not None:
                try:
                    self.pool.close()
                except Exception:
                    pass
                self.pool = None
            logger.warning(f"[TimescaleDB] Connection unavailable, using fallback: {exc}")
            return False

    def init_schema(self) -> bool:
        if not self.connect() or self.pool is None:
            return False
        if self._schema_ready:
            return True
        try:
            with self.pool.connection() as conn:
                conn.execute("CREATE EXTENSION IF NOT EXISTS timescaledb;")
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS alerts (
                        alert_id TEXT NOT NULL,
                        event_ts TIMESTAMPTZ NOT NULL,
                        ingested_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                        source TEXT NOT NULL DEFAULT 'polling',
                        rule_id TEXT,
                        rule_level INTEGER NOT NULL DEFAULT 0,
                        rule_description TEXT,
                        agent_id TEXT,
                        agent_name TEXT,
                        agent_ip TEXT,
                        src_ip TEXT,
                        dst_ip TEXT,
                        mitre_ids TEXT[] NOT NULL DEFAULT '{}',
                        payload JSONB NOT NULL,
                        PRIMARY KEY (alert_id, event_ts)
                    );
                    """
                )
                conn.execute(
                    "SELECT create_hypertable('alerts', 'event_ts', chunk_time_interval => INTERVAL '7 days', if_not_exists => TRUE);"
                )
                conn.execute("CREATE INDEX IF NOT EXISTS idx_alerts_event_ts ON alerts (event_ts DESC);")
                conn.execute("CREATE INDEX IF NOT EXISTS idx_alerts_agent_ts ON alerts (agent_name, event_ts DESC);")
                conn.execute("CREATE INDEX IF NOT EXISTS idx_alerts_rule_ts ON alerts (rule_id, event_ts DESC);")
                conn.execute("CREATE INDEX IF NOT EXISTS idx_alerts_srcip_ts ON alerts (src_ip, event_ts DESC);")
                conn.execute("CREATE INDEX IF NOT EXISTS idx_alerts_level_ts ON alerts (rule_level, event_ts DESC);")

                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS incident_timeline_samples (
                        bucket_ts TIMESTAMPTZ NOT NULL,
                        incident_id TEXT NOT NULL,
                        priority_score INTEGER NOT NULL DEFAULT 0,
                        alert_count INTEGER NOT NULL DEFAULT 0,
                        entity TEXT,
                        PRIMARY KEY (incident_id, bucket_ts)
                    );
                    """
                )
                conn.execute(
                    "SELECT create_hypertable('incident_timeline_samples', 'bucket_ts', chunk_time_interval => INTERVAL '7 days', if_not_exists => TRUE);"
                )

                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS correlated_incidents (
                        incident_id TEXT PRIMARY KEY,
                        group_id TEXT NOT NULL,
                        entity TEXT,
                        first_seen TIMESTAMPTZ NOT NULL,
                        last_seen TIMESTAMPTZ NOT NULL,
                        priority_score INTEGER NOT NULL DEFAULT 0,
                        risk_score INTEGER NOT NULL DEFAULT 0,
                        confidence_score INTEGER NOT NULL DEFAULT 50,
                        correlation_type TEXT,
                        alert_count INTEGER NOT NULL DEFAULT 0,
                        devices TEXT[] NOT NULL DEFAULT '{}',
                        source_ips TEXT[] NOT NULL DEFAULT '{}',
                        destination_ips TEXT[] NOT NULL DEFAULT '{}',
                        mitre_techniques TEXT[] NOT NULL DEFAULT '{}',
                        mitre_tactics TEXT[] NOT NULL DEFAULT '{}',
                        alert_ids TEXT[] NOT NULL DEFAULT '{}',
                        is_frozen BOOLEAN NOT NULL DEFAULT FALSE,
                        snapshot_created_at TIMESTAMPTZ,
                        payload JSONB NOT NULL,
                        updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
                    );
                    """
                )
                conn.execute(
                    "ALTER TABLE correlated_incidents ADD COLUMN IF NOT EXISTS alert_ids TEXT[] NOT NULL DEFAULT '{}';"
                )
                conn.execute(
                    """
                    UPDATE correlated_incidents
                    SET alert_ids = ARRAY(SELECT jsonb_array_elements_text(payload->'alert_ids'))
                    WHERE cardinality(alert_ids) = 0
                      AND jsonb_typeof(payload->'alert_ids') = 'array'
                      AND jsonb_array_length(payload->'alert_ids') > 0;
                    """
                )
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_incidents_seen ON correlated_incidents (last_seen DESC, first_seen DESC);"
                )
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_incidents_priority ON correlated_incidents (priority_score DESC, last_seen DESC);"
                )
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_incidents_mitre_gin ON correlated_incidents USING GIN (mitre_techniques);"
                )
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_incidents_devices_gin ON correlated_incidents USING GIN (devices);"
                )
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_incidents_srcips_gin ON correlated_incidents USING GIN (source_ips);"
                )
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_incidents_alert_ids_gin ON correlated_incidents USING GIN (alert_ids);"
                )
            self._schema_ready = True
            return True
        except Exception as exc:
            self.last_error = str(exc)
            logger.error(f"[TimescaleDB] Failed to initialize schema: {exc}")
            return False

    def upsert_alerts(self, alerts: List[Dict[str, Any]], source: str = "polling") -> int:
        if not alerts or not self.init_schema() or self.pool is None or Jsonb is None:
            return 0
        now = datetime.now(timezone.utc)
        rows = []
        for item in alerts:
            if not isinstance(item, dict):
                continue
            alert_id = _safe_alert_id(item)
            event_ts = parse_timestamp(item.get("@timestamp") or item.get("timestamp"), fallback=now) or now
            rule = item.get("rule") or {}
            if not isinstance(rule, dict):
                rule = {}
            agent = item.get("agent") or {}
            if not isinstance(agent, dict):
                agent = {}
            src_ip, dst_ip = _extract_ip_candidates(item)
            try:
                level = int(rule.get("level") or 0)
            except (TypeError, ValueError):
                level = 0
            rows.append((
                alert_id,
                event_ts,
                source,
                str(rule.get("id")) if rule.get("id") is not None else None,
                level,
                str(rule.get("description") or "")[:1000] if rule.get("description") else None,
                str(agent.get("id")) if agent.get("id") is not None else None,
                str(agent.get("name")) if agent.get("name") else None,
                str(agent.get("ip")) if agent.get("ip") else None,
                src_ip,
                dst_ip,
                _extract_mitre_ids(item),
                Jsonb(json.loads(json.dumps(item, ensure_ascii=False, default=str))),
            ))

        if not rows:
            return 0

        try:
            with self.pool.connection() as conn:
                with conn.cursor() as cur:
                    cur.executemany(
                        """
                        INSERT INTO alerts (
                            alert_id, event_ts, source, rule_id, rule_level, rule_description,
                            agent_id, agent_name, agent_ip, src_ip, dst_ip, mitre_ids, payload
                        )
                        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                        ON CONFLICT (alert_id, event_ts) DO NOTHING;
                        """,
                        rows,
                    )
            return len(rows)
        except Exception as exc:
            self.last_error = str(exc)
            logger.error(f"[TimescaleDB] upsert_alerts error: {exc}")
            return 0

    def query_alerts(
        self,
        start_ts: Optional[datetime] = None,
        end_ts: Optional[datetime] = None,
        limit: int = 200,
        min_level: Optional[int] = None,
    ) -> List[Dict[str, Any]]:
        if not self.init_schema() or self.pool is None:
            return []
        clauses = []
        params: List[Any] = []
        if start_ts is not None:
            clauses.append("event_ts >= %s")
            params.append(start_ts)
        if end_ts is not None:
            clauses.append("event_ts <= %s")
            params.append(end_ts)
        if min_level is not None:
            clauses.append("rule_level >= %s")
            params.append(int(min_level))

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(max(1, int(limit)))

        try:
            with self.pool.connection() as conn:
                rows = conn.execute(
                    f"SELECT payload FROM alerts {where_sql} ORDER BY event_ts DESC LIMIT %s;",
                    params,
                ).fetchall()
            return [row[0] for row in rows if isinstance(row[0], dict)]
        except Exception as exc:
            self.last_error = str(exc)
            logger.error(f"[TimescaleDB] query_alerts error: {exc}")
            return []

    def upsert_incidents(
        self,
        groups: List[Dict[str, Any]],
        freeze: bool = False,
        preserve_frozen: bool = True,
        overlap_threshold: float = 0.40,
    ) -> int:
        if not groups or not self.init_schema() or self.pool is None or Jsonb is None:
            return 0

        inc_rows = []
        sample_rows = []
        now = datetime.now(timezone.utc)

        try:
            with self.pool.connection() as conn:
                for group in groups:
                    if not isinstance(group, dict):
                        continue
                    incident_id = str(group.get("incident_id") or group.get("group_id") or "").strip()
                    if not incident_id:
                        continue
                    group_id = str(group.get("group_id") or incident_id)
                    first_seen, last_seen = _extract_incident_bounds(group)

                    sanitized = json.loads(json.dumps(group, ensure_ascii=False, default=str))
                    alert_ids = extract_incident_alert_ids(sanitized)
                    alert_id_set = set(alert_ids)

                    # Collapse sliding-window anchor drift & entity label flips against existing incidents
                    if not freeze and alert_ids:
                        existing_match = None
                        candidates = conn.execute(
                            """
                            SELECT incident_id, is_frozen, alert_ids
                            FROM correlated_incidents
                            WHERE incident_id = %s OR alert_ids && %s::text[]
                            ORDER BY is_frozen DESC, priority_score DESC, alert_count DESC, last_seen DESC
                            LIMIT 20;
                            """,
                            (incident_id, alert_ids),
                        ).fetchall()
                        for cand_id, cand_frozen, cand_ids in candidates:
                            cand_set = set(cand_ids or [])
                            if cand_id == incident_id or incidents_overlap(alert_id_set, cand_set, threshold=overlap_threshold):
                                existing_match = (cand_id, bool(cand_frozen), cand_ids or [])
                                break
                        if existing_match is not None:
                            cand_id, cand_frozen, cand_ids = existing_match
                            if cand_frozen and preserve_frozen:
                                continue
                            incident_id = cand_id
                            group_id = cand_id
                            merged_ids = list(dict.fromkeys([*cand_ids, *alert_ids]))
                            alert_ids = merged_ids
                            sanitized["incident_id"] = cand_id
                            sanitized["group_id"] = cand_id
                            sanitized["alert_ids"] = merged_ids

                    sanitized.setdefault("incident_id", incident_id)
                    sanitized.setdefault("group_id", group_id)
                    sanitized.setdefault("first_seen", first_seen.isoformat())
                    sanitized.setdefault("last_seen", last_seen.isoformat())
                    if alert_ids and not sanitized.get("alert_ids"):
                        sanitized["alert_ids"] = alert_ids

                    breakdown = sanitized.get("breakdown") if isinstance(sanitized.get("breakdown"), dict) else {}
                    devices = [str(x) for x in (sanitized.get("devices") or []) if x]
                    src_ips = [str(x) for x in (sanitized.get("source_ips") or []) if x]
                    dst_ips = [str(x) for x in (sanitized.get("destination_ips") or []) if x]
                    mitre_tech = [
                        str(x)
                        for x in (
                            sanitized.get("mitre_techniques")
                            or breakdown.get("mitre_techniques_found")
                            or []
                        )
                        if x
                    ]
                    mitre_tactics = [
                        str(x)
                        for x in (
                            sanitized.get("mitre_tactics")
                            or breakdown.get("mitre_tactics_found")
                            or []
                        )
                        if x
                    ]
                    priority_score = int(sanitized.get("priority_score") or sanitized.get("risk_score") or 0)
                    risk_score = int(sanitized.get("risk_score") or priority_score)
                    confidence_score = int(sanitized.get("confidence_score") or 50)
                    alert_count = int(sanitized.get("alert_count") or len(sanitized.get("alerts") or []))
                    snapshot_created_at = parse_timestamp(sanitized.get("snapshot_created_at")) if freeze else None
                    if freeze and snapshot_created_at is None:
                        snapshot_created_at = now

                    inc_rows.append((
                        incident_id,
                        group_id,
                        str(sanitized.get("entity") or "")[:300] or None,
                        first_seen,
                        last_seen,
                        priority_score,
                        risk_score,
                        confidence_score,
                        str(sanitized.get("correlation_type") or "")[:120] or None,
                        alert_count,
                        devices,
                        src_ips,
                        dst_ips,
                        mitre_tech,
                        mitre_tactics,
                        alert_ids,
                        bool(freeze),
                        snapshot_created_at,
                        Jsonb(sanitized),
                    ))
                    sample_rows.append((
                        last_seen,
                        incident_id,
                        priority_score,
                        alert_count,
                        str(sanitized.get("entity") or "")[:300] or None,
                    ))

                if not inc_rows:
                    return 0

                if freeze:
                    conflict_sql = """
                        ON CONFLICT (incident_id) DO UPDATE SET
                            group_id = EXCLUDED.group_id,
                            entity = EXCLUDED.entity,
                            first_seen = LEAST(correlated_incidents.first_seen, EXCLUDED.first_seen),
                            last_seen = GREATEST(correlated_incidents.last_seen, EXCLUDED.last_seen),
                            priority_score = EXCLUDED.priority_score,
                            risk_score = EXCLUDED.risk_score,
                            confidence_score = EXCLUDED.confidence_score,
                            correlation_type = EXCLUDED.correlation_type,
                            alert_count = EXCLUDED.alert_count,
                            devices = EXCLUDED.devices,
                            source_ips = EXCLUDED.source_ips,
                            destination_ips = EXCLUDED.destination_ips,
                            mitre_techniques = EXCLUDED.mitre_techniques,
                            mitre_tactics = EXCLUDED.mitre_tactics,
                            alert_ids = ARRAY(SELECT DISTINCT x FROM unnest(correlated_incidents.alert_ids || EXCLUDED.alert_ids) AS x),
                            is_frozen = TRUE,
                            snapshot_created_at = COALESCE(correlated_incidents.snapshot_created_at, EXCLUDED.snapshot_created_at),
                            payload = EXCLUDED.payload,
                            updated_at = NOW();
                    """
                elif preserve_frozen:
                    conflict_sql = """
                        ON CONFLICT (incident_id) DO UPDATE SET
                            group_id = EXCLUDED.group_id,
                            entity = EXCLUDED.entity,
                            first_seen = LEAST(correlated_incidents.first_seen, EXCLUDED.first_seen),
                            last_seen = GREATEST(correlated_incidents.last_seen, EXCLUDED.last_seen),
                            priority_score = EXCLUDED.priority_score,
                            risk_score = EXCLUDED.risk_score,
                            confidence_score = EXCLUDED.confidence_score,
                            correlation_type = EXCLUDED.correlation_type,
                            alert_count = EXCLUDED.alert_count,
                            devices = EXCLUDED.devices,
                            source_ips = EXCLUDED.source_ips,
                            destination_ips = EXCLUDED.destination_ips,
                            mitre_techniques = EXCLUDED.mitre_techniques,
                            mitre_tactics = EXCLUDED.mitre_tactics,
                            alert_ids = ARRAY(SELECT DISTINCT x FROM unnest(correlated_incidents.alert_ids || EXCLUDED.alert_ids) AS x),
                            payload = EXCLUDED.payload,
                            updated_at = NOW()
                        WHERE NOT correlated_incidents.is_frozen;
                    """
                else:
                    conflict_sql = """
                        ON CONFLICT (incident_id) DO UPDATE SET
                            group_id = EXCLUDED.group_id,
                            entity = EXCLUDED.entity,
                            first_seen = LEAST(correlated_incidents.first_seen, EXCLUDED.first_seen),
                            last_seen = GREATEST(correlated_incidents.last_seen, EXCLUDED.last_seen),
                            priority_score = EXCLUDED.priority_score,
                            risk_score = EXCLUDED.risk_score,
                            confidence_score = EXCLUDED.confidence_score,
                            correlation_type = EXCLUDED.correlation_type,
                            alert_count = EXCLUDED.alert_count,
                            devices = EXCLUDED.devices,
                            source_ips = EXCLUDED.source_ips,
                            destination_ips = EXCLUDED.destination_ips,
                            mitre_techniques = EXCLUDED.mitre_techniques,
                            mitre_tactics = EXCLUDED.mitre_tactics,
                            alert_ids = ARRAY(SELECT DISTINCT x FROM unnest(correlated_incidents.alert_ids || EXCLUDED.alert_ids) AS x),
                            payload = EXCLUDED.payload,
                            updated_at = NOW();
                    """

                with conn.cursor() as cur:
                    cur.executemany(
                        f"""
                        INSERT INTO correlated_incidents (
                            incident_id, group_id, entity, first_seen, last_seen,
                            priority_score, risk_score, confidence_score, correlation_type,
                            alert_count, devices, source_ips, destination_ips,
                            mitre_techniques, mitre_tactics, alert_ids, is_frozen, snapshot_created_at, payload
                        )
                        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                        {conflict_sql}
                        """,
                        inc_rows,
                    )
                    cur.executemany(
                        """
                        INSERT INTO incident_timeline_samples (bucket_ts, incident_id, priority_score, alert_count, entity)
                        VALUES (%s, %s, %s, %s, %s)
                        ON CONFLICT (incident_id, bucket_ts) DO NOTHING;
                        """,
                        sample_rows,
                    )
            return len(inc_rows)
        except Exception as exc:
            self.last_error = str(exc)
            logger.error(f"[TimescaleDB] upsert_incidents error: {exc}")
            return 0

    def cleanup_duplicate_incidents(self, threshold: float = 0.40) -> int:
        """Delete non-frozen duplicate incident rows whose alert_ids overlap >= threshold with a canonical row."""
        if not self.init_schema() or self.pool is None:
            return 0
        try:
            with self.pool.connection() as conn:
                rows = conn.execute(
                    """
                    SELECT incident_id, is_frozen, alert_ids, payload
                    FROM correlated_incidents
                    ORDER BY is_frozen DESC, priority_score DESC, alert_count DESC, last_seen DESC;
                    """
                ).fetchall()

                kept_sets: List[set[str]] = []
                to_delete: List[str] = []
                for inc_id, is_frozen, row_ids, payload in rows:
                    id_list = list(row_ids or [])
                    if not id_list and isinstance(payload, dict):
                        id_list = extract_incident_alert_ids(payload)
                    id_set = set(id_list)
                    if is_frozen:
                        if id_set:
                            kept_sets.append(id_set)
                        continue
                    if id_set and any(incidents_overlap(id_set, kset, threshold=threshold) for kset in kept_sets):
                        to_delete.append(inc_id)
                        continue
                    if id_set:
                        kept_sets.append(id_set)

                if to_delete:
                    conn.execute(
                        "DELETE FROM correlated_incidents WHERE incident_id = ANY(%s) AND NOT is_frozen;",
                        (to_delete,),
                    )
                    conn.execute(
                        "DELETE FROM incident_timeline_samples WHERE incident_id = ANY(%s);",
                        (to_delete,),
                    )
                return len(to_delete)
        except Exception as exc:
            self.last_error = str(exc)
            logger.error(f"[TimescaleDB] cleanup_duplicate_incidents error: {exc}")
            return 0

    def get_incident_by_id(self, incident_id: str) -> Optional[Dict[str, Any]]:
        if not incident_id or not self.init_schema() or self.pool is None:
            return None
        try:
            with self.pool.connection() as conn:
                row = conn.execute(
                    """
                    SELECT payload, is_frozen, snapshot_created_at, first_seen, last_seen
                    FROM correlated_incidents
                    WHERE incident_id = %s OR group_id = %s
                    LIMIT 1;
                    """,
                    (incident_id, incident_id),
                ).fetchone()
            if not row or not isinstance(row[0], dict):
                return None
            payload = dict(row[0])
            payload["is_frozen"] = bool(row[1])
            payload["storage_source"] = "timescaledb"
            if row[2] and not payload.get("snapshot_created_at"):
                payload["snapshot_created_at"] = row[2].isoformat()
            if row[3] and not payload.get("first_seen"):
                payload["first_seen"] = row[3].isoformat()
            if row[4] and not payload.get("last_seen"):
                payload["last_seen"] = row[4].isoformat()
            return payload
        except Exception as exc:
            self.last_error = str(exc)
            logger.error(f"[TimescaleDB] get_incident_by_id error: {exc}")
            return None

    def query_incidents(
        self,
        start_ts: Optional[datetime] = None,
        end_ts: Optional[datetime] = None,
        min_priority: Optional[int] = None,
        search: Optional[str] = None,
        limit: int = 100,
    ) -> List[Dict[str, Any]]:
        if not self.init_schema() or self.pool is None:
            return []

        clauses = []
        params: List[Any] = []
        if start_ts is not None:
            clauses.append("last_seen >= %s")
            params.append(start_ts)
        if end_ts is not None:
            clauses.append("first_seen <= %s")
            params.append(end_ts)
        if min_priority is not None:
            clauses.append("priority_score >= %s")
            params.append(int(min_priority))
        if search and search.strip():
            like_pattern = f"%{search.strip()}%"
            clauses.append(
                "("
                "incident_id ILIKE %s OR "
                "COALESCE(entity, '') ILIKE %s OR "
                "array_to_string(devices, ' ') ILIKE %s OR "
                "array_to_string(source_ips, ' ') ILIKE %s OR "
                "array_to_string(mitre_techniques, ' ') ILIKE %s OR "
                "payload::text ILIKE %s"
                ")"
            )
            params.extend([like_pattern] * 6)

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(max(1, int(limit)))

        try:
            with self.pool.connection() as conn:
                rows = conn.execute(
                    f"""
                    SELECT payload, is_frozen, first_seen, last_seen, snapshot_created_at
                    FROM correlated_incidents
                    {where_sql}
                    ORDER BY priority_score DESC, last_seen DESC
                    LIMIT %s;
                    """,
                    params,
                ).fetchall()
            results: List[Dict[str, Any]] = []
            for row in rows:
                if not isinstance(row[0], dict):
                    continue
                item = dict(row[0])
                item["is_frozen"] = bool(row[1])
                item["storage_source"] = "timescaledb"
                if row[2] and not item.get("first_seen"):
                    item["first_seen"] = row[2].isoformat()
                if row[3] and not item.get("last_seen"):
                    item["last_seen"] = row[3].isoformat()
                if row[4] and not item.get("snapshot_created_at"):
                    item["snapshot_created_at"] = row[4].isoformat()
                results.append(item)
            return results
        except Exception as exc:
            self.last_error = str(exc)
            logger.error(f"[TimescaleDB] query_incidents error: {exc}")
            return []

    def query_incident_summaries(
        self,
        start_ts: Optional[datetime] = None,
        end_ts: Optional[datetime] = None,
        min_priority: Optional[int] = None,
        search: Optional[str] = None,
        limit: int = 60,
        min_alerts: int = 2,
    ) -> List[Dict[str, Any]]:
        """Query compact incident metadata without fetching heavy JSONB payloads."""
        if not self.init_schema() or self.pool is None:
            return []

        involved_expr = """COALESCE(
            CASE WHEN (payload->>'involved_alerts') ~ '^[0-9]+$'
                 THEN NULLIF((payload->>'involved_alerts')::int, 0)
                 ELSE NULL END,
            CASE WHEN jsonb_typeof(payload->'alerts') = 'array'
                 THEN jsonb_array_length(payload->'alerts')
                 ELSE NULL END,
            alert_count
        )"""

        clauses: List[str] = []
        params: List[Any] = []
        if start_ts is not None:
            clauses.append("last_seen >= %s")
            params.append(start_ts)
        if end_ts is not None:
            clauses.append("first_seen <= %s")
            params.append(end_ts)
        if min_priority is not None:
            clauses.append("priority_score >= %s")
            params.append(int(min_priority))
        if min_alerts and int(min_alerts) > 1:
            clauses.append(f"{involved_expr} >= %s")
            params.append(int(min_alerts))
        if search and search.strip():
            like_pattern = f"%{search.strip()}%"
            clauses.append(
                "("
                "incident_id ILIKE %s OR "
                "COALESCE(entity, '') ILIKE %s OR "
                "array_to_string(devices, ' ') ILIKE %s OR "
                "array_to_string(source_ips, ' ') ILIKE %s OR "
                "array_to_string(mitre_techniques, ' ') ILIKE %s"
                ")"
            )
            params.extend([like_pattern] * 5)

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(max(1, int(limit)))

        try:
            with self.pool.connection() as conn:
                rows = conn.execute(
                    f"""
                    SELECT
                        incident_id,
                        group_id,
                        entity,
                        priority_score,
                        risk_score,
                        confidence_score,
                        alert_count,
                        {involved_expr} AS involved_alerts,
                        first_seen,
                        last_seen,
                        is_frozen
                    FROM correlated_incidents
                    {where_sql}
                    ORDER BY priority_score DESC, last_seen DESC
                    LIMIT %s;
                    """,
                    params,
                ).fetchall()
            results: List[Dict[str, Any]] = []
            for row in rows:
                results.append({
                    "incident_id": row[0],
                    "group_id": row[1],
                    "entity": row[2] or "",
                    "priority_score": int(row[3] or 0),
                    "risk_score": int(row[4] or 0),
                    "confidence_score": int(row[5] or 0),
                    "alert_count": int(row[6] or 0),
                    "involved_alerts": int(row[7] or 0),
                    "first_seen": row[8].isoformat() if row[8] else None,
                    "last_seen": row[9].isoformat() if row[9] else None,
                    "is_frozen": bool(row[10]),
                    "storage_source": "timescaledb",
                })
            return results
        except Exception as exc:
            self.last_error = str(exc)
            logger.error(f"[TimescaleDB] query_incident_summaries error: {exc}")
            return []

    def count_incidents(self) -> int:
        if not self.init_schema() or self.pool is None:
            return 0
        try:
            with self.pool.connection() as conn:
                row = conn.execute("SELECT COUNT(*) FROM correlated_incidents;").fetchone()
            return int(row[0]) if row else 0
        except Exception:
            return 0

    def backfill_snapshots_from_dir(self, snapshots_dir: Optional[Path]) -> Dict[str, int]:
        stats = {"files_scanned": 0, "incidents_backfilled": 0, "alerts_backfilled": 0}
        if not snapshots_dir or not snapshots_dir.exists() or not self.init_schema():
            return stats

        incidents_to_upsert: List[Dict[str, Any]] = []
        alerts_to_upsert: List[Dict[str, Any]] = []
        for path in sorted(snapshots_dir.glob("*.json")):
            stats["files_scanned"] += 1
            try:
                raw = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                continue
            group = raw.get("group") if isinstance(raw, dict) and isinstance(raw.get("group"), dict) else raw
            if not isinstance(group, dict):
                continue
            incident_id = str(
                raw.get("snapshot_id")
                or group.get("incident_id")
                or group.get("group_id")
                or path.stem
            ).strip()
            if not incident_id:
                continue
            group = dict(group)
            group["incident_id"] = incident_id
            group["group_id"] = group.get("group_id") or incident_id
            if raw.get("created_at") and not group.get("snapshot_created_at"):
                group["snapshot_created_at"] = raw.get("created_at")
            incidents_to_upsert.append(group)
            for alert in group.get("alerts") or []:
                if isinstance(alert, dict):
                    alerts_to_upsert.append(alert)

        if alerts_to_upsert:
            stats["alerts_backfilled"] = self.upsert_alerts(alerts_to_upsert, source="snapshot_backfill")
        if incidents_to_upsert:
            stats["incidents_backfilled"] = self.upsert_incidents(
                incidents_to_upsert,
                freeze=True,
                preserve_frozen=False,
            )
        return stats

    def get_health(self) -> Dict[str, Any]:
        if _is_storage_disabled():
            return {"connected": False, "disabled": True, "engine": "TimescaleDB"}
        if not self.init_schema() or self.pool is None:
            return {
                "connected": False,
                "disabled": False,
                "engine": "TimescaleDB",
                "error": self.last_error,
            }
        try:
            with self.pool.connection() as conn:
                pg_ver = conn.execute("SHOW server_version;").fetchone()[0]
                ext_row = conn.execute(
                    "SELECT extversion FROM pg_extension WHERE extname = 'timescaledb';"
                ).fetchone()
                hypertables = [
                    r[0]
                    for r in conn.execute(
                        "SELECT hypertable_name FROM timescaledb_information.hypertables ORDER BY hypertable_name;"
                    ).fetchall()
                ]
                alerts_count = int(conn.execute("SELECT COUNT(*) FROM alerts;").fetchone()[0])
                inc_row = conn.execute(
                    "SELECT COUNT(*), MIN(first_seen), MAX(last_seen) FROM correlated_incidents;"
                ).fetchone()
            return {
                "connected": True,
                "engine": "TimescaleDB",
                "postgres_version": str(pg_ver),
                "timescaledb_version": str(ext_row[0]) if ext_row else None,
                "hypertables": hypertables,
                "alerts_count": alerts_count,
                "incidents_count": int(inc_row[0]) if inc_row else 0,
                "oldest_incident": inc_row[1].isoformat() if inc_row and inc_row[1] else None,
                "newest_incident": inc_row[2].isoformat() if inc_row and inc_row[2] else None,
            }
        except Exception as exc:
            self.last_error = str(exc)
            return {
                "connected": False,
                "engine": "TimescaleDB",
                "error": str(exc),
            }

    def close(self) -> None:
        if self.pool is not None:
            try:
                self.pool.close()
            except Exception:
                pass
            self.pool = None
        self.connected = False


class RedisCoordinator:
    """Redis Streams queue, Pub/Sub SSE bus, distributed leader lock, and shared cache."""

    INGEST_STREAM = "agentwazuh:ingest_stream"
    INGEST_GROUP = "agentwazuh-workers"
    SSE_CHANNEL = "agentwazuh:sse_events"
    POLLER_LOCK_KEY = "agentwazuh:poller_lock"
    STATUS_CACHE_KEY = "agentwazuh:system_status"
    RECENT_ALERTS_KEY = "agentwazuh:recent_alerts"
    CORRELATED_CACHE_PREFIX = "agentwazuh:correlated:"

    _LOCK_LUA = """
    local key = KEYS[1]
    local owner = ARGV[1]
    local ttl = tonumber(ARGV[2])
    local cur = redis.call('GET', key)
    if (not cur) or (cur == owner) then
        redis.call('SET', key, owner, 'EX', ttl)
        return 1
    end
    return 0
    """

    _UNLOCK_LUA = """
    local key = KEYS[1]
    local owner = ARGV[1]
    if redis.call('GET', key) == owner then
        return redis.call('DEL', key)
    end
    return 0
    """

    def __init__(self, redis_url: Optional[str] = None, worker_id: Optional[str] = None):
        self.redis_url = redis_url or os.getenv("REDIS_URL") or DEFAULT_REDIS_URL
        self.worker_id = worker_id or f"{socket.gethostname()}:{os.getpid()}:{uuid.uuid4().hex[:8]}"
        self.client: Optional[Any] = None
        self.connected: bool = False
        self.last_error: Optional[str] = None
        self._group_ready: bool = False

    def connect(self) -> bool:
        if _is_storage_disabled():
            self.connected = False
            self.last_error = "Disabled via AGENTWAZUH_STORAGE_DISABLE"
            return False
        if not REDIS_AVAILABLE:
            self.connected = False
            self.last_error = "redis package not installed"
            return False
        if self.connected and self.client is not None:
            try:
                self.client.ping()
                return True
            except Exception:
                self.connected = False
        try:
            self.client = redis.Redis.from_url(
                self.redis_url,
                decode_responses=True,
                socket_connect_timeout=3,
                socket_timeout=3,
            )
            self.client.ping()
            self._ensure_ingest_group()
            self.connected = True
            self.last_error = None
            return True
        except Exception as exc:
            self.connected = False
            self.last_error = str(exc)
            self.client = None
            logger.warning(f"[Redis] Connection unavailable, using local fallback: {exc}")
            return False

    def _ensure_ingest_group(self) -> None:
        if self.client is None or self._group_ready:
            return
        try:
            self.client.xgroup_create(self.INGEST_STREAM, self.INGEST_GROUP, id="0", mkstream=True)
        except Exception as exc:
            if "BUSYGROUP" not in str(exc):
                raise
        self._group_ready = True

    def enqueue_alerts(self, alerts: List[Dict[str, Any]], source: str = "polling") -> Optional[str]:
        if not alerts or not self.connect() or self.client is None:
            return None
        try:
            payload = json.dumps(
                {"source": source, "alerts": alerts, "worker_id": self.worker_id},
                ensure_ascii=False,
                default=str,
            )
            return self.client.xadd(
                self.INGEST_STREAM,
                {"payload": payload, "count": str(len(alerts)), "source": source},
                maxlen=50000,
                approximate=True,
            )
        except Exception as exc:
            self.last_error = str(exc)
            return None

    def consume_ingest_batch(
        self, consumer_name: Optional[str] = None, count: int = 20, block_ms: int = 500
    ) -> List[Tuple[str, List[Dict[str, Any]], str]]:
        if not self.connect() or self.client is None:
            return []
        try:
            self._ensure_ingest_group()
            streams = self.client.xreadgroup(
                self.INGEST_GROUP,
                consumer_name or self.worker_id,
                {self.INGEST_STREAM: ">"},
                count=count,
                block=block_ms,
            )
            batch: List[Tuple[str, List[Dict[str, Any]], str]] = []
            for _stream_name, entries in streams or []:
                for msg_id, fields in entries:
                    try:
                        parsed = json.loads(fields.get("payload") or "{}")
                        alerts = parsed.get("alerts") if isinstance(parsed, dict) else []
                        src = str(parsed.get("source") or fields.get("source") or "stream")
                        if isinstance(alerts, list):
                            batch.append((msg_id, alerts, src))
                    except json.JSONDecodeError:
                        batch.append((msg_id, [], "invalid"))
            return batch
        except Exception as exc:
            self.last_error = str(exc)
            return []

    def ack_messages(self, msg_ids: List[str]) -> int:
        if not msg_ids or not self.connect() or self.client is None:
            return 0
        try:
            return int(self.client.xack(self.INGEST_STREAM, self.INGEST_GROUP, *msg_ids))
        except Exception:
            return 0

    def publish_sse_alerts(self, alerts: List[Dict[str, Any]]) -> bool:
        if not alerts or not self.connect() or self.client is None:
            return False
        try:
            event = json.dumps({"type": "alerts", "alerts": alerts}, ensure_ascii=False, default=str)
            self.client.publish(self.SSE_CHANNEL, event)
            return True
        except Exception as exc:
            self.last_error = str(exc)
            return False

    async def listen_sse_pubsub(
        self,
        on_message: Callable[[str], Awaitable[None] | None],
        stop_event: asyncio.Event,
    ) -> None:
        if _is_storage_disabled() or not REDIS_AVAILABLE or aioredis is None:
            return
        while not stop_event.is_set():
            client = None
            pubsub = None
            try:
                client = aioredis.from_url(self.redis_url, decode_responses=True)
                pubsub = client.pubsub()
                await pubsub.subscribe(self.SSE_CHANNEL)
                while not stop_event.is_set():
                    message = await pubsub.get_message(ignore_subscribe_messages=True, timeout=1.0)
                    if message and message.get("type") == "message" and message.get("data"):
                        res = on_message(str(message["data"]))
                        if asyncio.iscoroutine(res):
                            await res
                    await asyncio.sleep(0.02)
            except asyncio.CancelledError:
                break
            except Exception as exc:
                self.last_error = str(exc)
                await asyncio.sleep(2.0)
            finally:
                if pubsub is not None:
                    try:
                        await pubsub.close()
                    except Exception:
                        pass
                if client is not None:
                    try:
                        await client.close()
                    except Exception:
                        pass

    def acquire_or_renew_poller_lock(self, ttl_seconds: int = 25) -> bool:
        if not self.connect() or self.client is None:
            return True  # Fallback to local single-worker behavior when Redis is absent
        try:
            acquired = self.client.eval(
                self._LOCK_LUA, 1, self.POLLER_LOCK_KEY, self.worker_id, int(ttl_seconds)
            )
            return int(acquired or 0) == 1
        except Exception:
            return True

    def release_poller_lock(self) -> None:
        if not self.connected or self.client is None:
            return
        try:
            self.client.eval(self._UNLOCK_LUA, 1, self.POLLER_LOCK_KEY, self.worker_id)
        except Exception:
            pass

    def set_json(self, key: str, value: Any, ttl_seconds: int = 60) -> bool:
        if not self.connect() or self.client is None:
            return False
        try:
            payload = json.dumps(value, ensure_ascii=False, default=str)
            self.client.setex(key, max(1, int(ttl_seconds)), payload)
            return True
        except Exception:
            return False

    def get_json(self, key: str) -> Optional[Any]:
        if not self.connect() or self.client is None:
            return None
        try:
            raw = self.client.get(key)
            return json.loads(raw) if raw else None
        except Exception:
            return None

    def invalidate_correlated_cache(self) -> int:
        if not self.connect() or self.client is None:
            return 0
        try:
            keys = list(self.client.scan_iter(match=f"{self.CORRELATED_CACHE_PREFIX}*", count=100))
            if keys:
                return int(self.client.delete(*keys))
            return 0
        except Exception:
            return 0

    def get_health(self) -> Dict[str, Any]:
        if _is_storage_disabled():
            return {"connected": False, "disabled": True, "engine": "Redis"}
        if not self.connect() or self.client is None:
            return {"connected": False, "disabled": False, "engine": "Redis", "error": self.last_error}
        try:
            info = self.client.info("server")
            stream_len = self.client.xlen(self.INGEST_STREAM)
            lock_owner = self.client.get(self.POLLER_LOCK_KEY)
            return {
                "connected": True,
                "engine": "Redis",
                "redis_version": info.get("redis_version"),
                "stream_name": self.INGEST_STREAM,
                "stream_length": int(stream_len),
                "poller_leader": lock_owner,
                "is_this_worker_leader": lock_owner == self.worker_id,
                "worker_id": self.worker_id,
            }
        except Exception as exc:
            self.last_error = str(exc)
            return {"connected": False, "engine": "Redis", "error": str(exc)}

    def close(self) -> None:
        self.release_poller_lock()
        if self.client is not None:
            try:
                self.client.close()
            except Exception:
                pass
            self.client = None
        self.connected = False


class StorageBackend:
    """Unified TimescaleDB + Redis storage & multi-worker coordinator."""

    def __init__(self, dsn: Optional[str] = None, redis_url: Optional[str] = None):
        self.tsdb = TimeSeriesStorage(dsn=dsn)
        self.redis = RedisCoordinator(redis_url=redis_url)
        self.initialized: bool = False
        self.backfill_stats: Dict[str, int] = {}

    def initialize(self, snapshots_dir: Optional[Path] = None) -> Dict[str, Any]:
        ts_ok = self.tsdb.init_schema()
        rd_ok = self.redis.connect()
        if ts_ok:
            if snapshots_dir is not None:
                self.backfill_stats = self.tsdb.backfill_snapshots_from_dir(snapshots_dir)
            removed = self.tsdb.cleanup_duplicate_incidents()
            self.backfill_stats["duplicates_cleaned"] = removed
            if rd_ok and removed > 0:
                self.redis.invalidate_correlated_cache()
        self.initialized = True
        return {
            "timescaledb_connected": ts_ok,
            "redis_connected": rd_ok,
            "backfill": self.backfill_stats,
        }

    def ingest_alerts(self, alerts: List[Dict[str, Any]], source: str = "polling") -> int:
        if not alerts:
            return 0
        inserted = 0
        if self.tsdb.connected or self.tsdb.init_schema():
            inserted = self.tsdb.upsert_alerts(alerts, source=source)
        if self.redis.connected or self.redis.connect():
            self.redis.enqueue_alerts(alerts, source=source)
            self.redis.invalidate_correlated_cache()
        return inserted

    def health(self) -> Dict[str, Any]:
        ts = self.tsdb.get_health()
        rd = self.redis.get_health()
        mode = "timescaledb+redis" if (ts.get("connected") and rd.get("connected")) else (
            "timescaledb_only" if ts.get("connected") else (
                "redis_only" if rd.get("connected") else "in_memory_fallback"
            )
        )
        return {
            "mode": mode,
            "timescaledb": ts,
            "redis": rd,
            "backfill": self.backfill_stats,
        }

    def close(self) -> None:
        self.redis.close()
        self.tsdb.close()
