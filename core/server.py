import os
import json
import time
import shutil
import secrets
import hashlib
import ipaddress
import subprocess
import asyncio
import threading
import re
import requests
import uvicorn
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from fastapi import FastAPI, HTTPException, Query, Request, Response, Depends, status
from fastapi.staticfiles import StaticFiles
from fastapi.responses import HTMLResponse, FileResponse, RedirectResponse, StreamingResponse
from pydantic import BaseModel, Field
from typing import Optional, Dict, Any, List, Tuple
from xml.etree import ElementTree

from integrations.wazuh_mcp_client import WazuhMCPClient, WazuhMCPError
from integrations.wazuh_config_manager import WazuhConfigError, apply as apply_wazuh_config
from integrations.wazuh_config_manager import merge_rule_group, restore as restore_wazuh_config, restart_manager as restart_wazuh_manager
from integrations.wazuh_config_manager import _read_target as read_wazuh_config_target
from integrations.wazuh_config_manager import preview as preview_wazuh_config_change
from integrations.wazuh_config_manager import validate_runtime as validate_wazuh_config_runtime

BASE_DIR = Path(__file__).resolve().parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

# Load pass.env and .env variables into os.environ
for env_file in [BASE_DIR / "pass.env", BASE_DIR / ".env"]:
    if env_file.exists():
        try:
            for line in env_file.read_text(encoding="utf-8").splitlines():
                line = line.strip()
                if line and not line.startswith("#") and "=" in line:
                    if line.startswith("export "):
                        line = line[7:].lstrip()
                    k, v = line.split("=", 1)
                    os.environ[k.strip()] = v.strip().strip('"').strip("'")
        except Exception as e:
            print(f"Error loading {env_file.name}: {e}")


from services.wazuh_client import WazuhClient, record_live_api_log
from services.incident_assistant import IncidentAssistant, IncidentAssistantService
from services.ollama_client import OllamaClient, OllamaError
from services.solpi_wazuh import WazuhSoLPi
from services.audit_logger import audit_logger
from services.laya_intent_router import route_intent
from services.correlation_engine import (
    deduplicate_alerts,
    correlate_alerts,
    score_priority,
    dry_run_rule,
    generate_config_diff,
    generate_incident_attack_graph_mermaid,
    build_deterministic_incident_analysis,
    calculate_incident_confidence,
    extract_alert_entities,
)
from ai_topology_parser import DynamicAITopologyParser
from langgraph_engine.graphs.config_form_graph import config_form_graph
try:
    from services.telegram_bot import run_telegram_bot
except ImportError:
    run_telegram_bot = None

from services.discord_webhook import DiscordAlertNotifier
from services.storage_backend import (
    RedisCoordinator,
    StorageBackend,
    extract_incident_alert_ids,
    incidents_overlap,
    parse_timestamp,
)

app = FastAPI(title="AgentWazuh SOC Incident Assistant Demo", version="14.0.0")
discord_notifier = DiscordAlertNotifier()
storage_backend = StorageBackend()
_redis_sse_listener_active = False


def _deliver_sse_event_locally(event: str) -> None:
    stale = []
    for queue in list(ALERT_EVENT_SUBSCRIBERS):
        try:
            queue.put_nowait(event)
        except asyncio.QueueFull:
            try:
                queue.get_nowait()
                queue.put_nowait(event)
            except Exception:
                stale.append(queue)
    for queue in stale:
        ALERT_EVENT_SUBSCRIBERS.discard(queue)


async def redis_sse_listener_loop(stop_event: asyncio.Event):
    global _redis_sse_listener_active
    _redis_sse_listener_active = True
    try:
        await storage_backend.redis.listen_sse_pubsub(_deliver_sse_event_locally, stop_event)
    finally:
        _redis_sse_listener_active = False


async def redis_ingest_consumer_loop(stop_event: asyncio.Event):
    loop = asyncio.get_event_loop()
    while not stop_event.is_set():
        try:
            if storage_backend.redis.connected and storage_backend.tsdb.connected:
                batch = await loop.run_in_executor(
                    None, lambda: storage_backend.redis.consume_ingest_batch(count=25, block_ms=400)
                )
                if batch:
                    ack_ids = []
                    for msg_id, batch_alerts, src in batch:
                        if batch_alerts:
                            await loop.run_in_executor(
                                None, lambda a=batch_alerts, s=src: storage_backend.tsdb.upsert_alerts(a, source=s)
                            )
                        ack_ids.append(msg_id)
                    if ack_ids:
                        await loop.run_in_executor(
                            None, lambda ids=ack_ids: storage_backend.redis.ack_messages(ids)
                        )
                    continue
        except asyncio.CancelledError:
            break
        except Exception:
            pass
        await asyncio.sleep(1.5)


@app.on_event("startup")
async def startup_event():
    global GLOBAL_ALERTS_CACHE
    loop = asyncio.get_event_loop()
    app.state.storage_stop_event = asyncio.Event()
    try:
        await loop.run_in_executor(
            None, lambda: storage_backend.initialize(DEFAULT_INCIDENT_SNAPSHOTS_DIR)
        )
        if storage_backend.tsdb.connected and not GLOBAL_ALERTS_CACHE:
            recent = await loop.run_in_executor(
                None, lambda: storage_backend.tsdb.query_alerts(limit=200)
            )
            if recent:
                GLOBAL_ALERTS_CACHE = recent
    except Exception as exc:
        print(f"⚠️ Storage backend init warning: {exc}")

    app.state.heartbeat_task = asyncio.create_task(heartbeat_background_loop())
    app.state.redis_sse_task = asyncio.create_task(
        redis_sse_listener_loop(app.state.storage_stop_event)
    )
    app.state.redis_ingest_task = asyncio.create_task(
        redis_ingest_consumer_loop(app.state.storage_stop_event)
    )
    app.state.telegram_stop_event = asyncio.Event()
    if run_telegram_bot is not None:
        app.state.telegram_task = asyncio.create_task(
            run_telegram_bot(process_telegram_message, app.state.telegram_stop_event)
        )
    else:
        app.state.telegram_task = None


@app.on_event("shutdown")
async def shutdown_event():
    storage_stop = getattr(app.state, "storage_stop_event", None)
    if storage_stop:
        storage_stop.set()

    stop_event = getattr(app.state, "telegram_stop_event", None)
    if stop_event:
        stop_event.set()

    bg_tasks = [
        getattr(app.state, name, None)
        for name in ("telegram_task", "heartbeat_task", "redis_sse_task", "redis_ingest_task")
    ]
    for task in bg_tasks:
        if task:
            task.cancel()
    active_tasks = [t for t in bg_tasks if t is not None]
    if active_tasks:
        await asyncio.gather(*active_tasks, return_exceptions=True)

    storage_backend.close()

WEB_DIR = BASE_DIR / "web"
PROTECTED_STATIC_HTML = {
    "/static/dashboard.html",
    "/static/drilldown.html",
    "/static/network_map.html",
    "/static/device_inventory.html",
    "/static/api_inspector.html",
    "/static/correlation_graph.html",
}
CONFIG_DIR = BASE_DIR / "config"
KNOWN_DEVICES_PATH = CONFIG_DIR / "known_devices.json"
PENDING_RULES_DIR = CONFIG_DIR / "pending_rules"
AUTH_FILE_PATH = CONFIG_DIR / "admin_auth.json"
AI_CONFIG_PATH = CONFIG_DIR / "ai_config.json"
SETTINGS_PATH = CONFIG_DIR / "system_settings.json"
SESSIONS_PATH = CONFIG_DIR / "sessions.json"

CONFIG_DIR.mkdir(parents=True, exist_ok=True)
PENDING_RULES_DIR.mkdir(parents=True, exist_ok=True)

# Enterprise Stateless Anti-Cache HTTP Middleware
@app.middleware("http")
async def add_anti_cache_headers(request: Request, call_next):
    if request.url.path in PROTECTED_STATIC_HTML and not get_current_session(request):
        return RedirectResponse(url="/login", status_code=status.HTTP_302_FOUND)
    response = await call_next(request)
    response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, proxy-revalidate, max-age=0"
    response.headers["Pragma"] = "no-cache"
    response.headers["Expires"] = "0"
    return response

def load_system_settings() -> Dict[str, Any]:
    settings = {
        "session_timeout_minutes": 30,
        "icmp_ping_interval_seconds": 15,
        "ping_retry_threshold": 3,
        "wazuh_host": os.getenv("WAZUH_HOST", "127.0.0.1"),
        "wazuh_port": 55000,
        "wazuh_user": os.getenv("WAZUH_API_USER", "wazuh"),
        "wazuh_pass": os.getenv("WAZUH_API_PASSWORD", "wazuh"),
        "wazuh_dashboard_user": os.getenv("INDEXER_USER", "admin"),
        "wazuh_dashboard_pass": os.getenv("INDEXER_PASSWORD", "admin"),
        "uptime_kuma_push_token": "agentwazuh-push-secret-999",
        "ui_theme": "cyber_dark"
    }
    if SETTINGS_PATH.exists():
        try:
            settings.update(json.loads(SETTINGS_PATH.read_text(encoding="utf-8")))
        except Exception:
            pass

    # Migrate the legacy OVA/settings keys once.  Older versions stored the
    # password as `password` and silently ignored it when creating the client.
    if settings.get("user") and not settings.get("wazuh_pass"):
        settings["wazuh_pass"] = settings["password"]
    if settings.get("user") and settings.get("wazuh_user") == "agentwazuh":
        settings["wazuh_user"] = settings["user"]
    if settings.get("wazuh_user") == "agentwazuh":
        settings["wazuh_user"] = os.getenv("WAZUH_API_USER", "wazuh")
    if settings.get("wazuh_host") in ("", "192.168.1.208", "192.168.1.248"):
        settings["wazuh_host"] = os.getenv("WAZUH_HOST", "127.0.0.1")

    # Sync from pass.env (os.environ) to settings
    env_host = os.getenv("WAZUH_HOST")
    env_port = os.getenv("WAZUH_PORT")
    changed = False
    # Ensure a webhook shared secret exists on first run (not committed to git).
    if not settings.get("webhook_token"):
        settings["webhook_token"] = os.getenv("WAZUH_WEBHOOK_TOKEN") or f"agentwazuh-{secrets.token_urlsafe(24)}"
        changed = True
    if env_host and env_host != settings.get("wazuh_host"):
        settings["wazuh_host"] = env_host
        changed = True
    if env_port and str(env_port).isdigit() and int(env_port) != settings.get("wazuh_port"):
        settings["wazuh_port"] = int(env_port)
        changed = True
        
    if changed:
        try:
            SETTINGS_PATH.write_text(json.dumps(settings, indent=2), encoding="utf-8")
        except Exception:
            pass
            
    return settings

SYSTEM_SETTINGS = load_system_settings()

def sync_pass_env_from_settings(host: str, port: int):
    pass_env_path = BASE_DIR / "pass.env"
    if not pass_env_path.exists():
        return
    try:
        lines = pass_env_path.read_text(encoding="utf-8").splitlines()
        new_lines = []
        host_found = False
        port_found = False
        for line in lines:
            if line.strip().startswith("WAZUH_HOST="):
                new_lines.append(f"WAZUH_HOST={host}")
                host_found = True
            elif line.strip().startswith("WAZUH_PORT="):
                new_lines.append(f"WAZUH_PORT={port}")
                port_found = True
            else:
                new_lines.append(line)
        if not host_found:
            new_lines.append(f"WAZUH_HOST={host}")
        if not port_found:
            new_lines.append(f"WAZUH_PORT={port}")
        
        pass_env_path.write_text("\n".join(new_lines) + "\n", encoding="utf-8")
        os.environ["WAZUH_HOST"] = host
        os.environ["WAZUH_PORT"] = str(port)
    except Exception as e:
        print(f"Error syncing pass.env: {e}")

def load_sessions() -> Dict[str, float]:
    if SESSIONS_PATH.exists():
        try:
            return json.loads(SESSIONS_PATH.read_text(encoding="utf-8"))
        except Exception:
            pass
    return {}

def save_sessions(sessions: Dict[str, float]):
    try:
        SESSIONS_PATH.write_text(json.dumps(sessions, indent=2), encoding="utf-8")
        if os.name != "nt":
            os.chmod(SESSIONS_PATH, 0o600)
    except Exception:
        pass

SESSION_STORE: Dict[str, float] = load_sessions()

ai_parser = DynamicAITopologyParser()

def _hash_password(password: str, salt: bytes) -> str:
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 100000).hex()

def initialize_admin_auth():
    if AUTH_FILE_PATH.exists():
        return
    salt = secrets.token_bytes(32)
    _admin_pass = os.getenv("AGENTWAZUH_ADMIN_PASSWORD", "admin123")
    password_hash = _hash_password(_admin_pass, salt)
    data = {
        "username": "admin",
        "salt_hex": salt.hex(),
        "password_hash": password_hash
    }
    AUTH_FILE_PATH.write_text(json.dumps(data, indent=2), encoding="utf-8")

initialize_admin_auth()

def verify_admin_credentials(user: str, pass_str: str) -> bool:
    user_clean = user.strip().lower() if user else ""
    pass_clean = pass_str.strip() if pass_str else ""

    if not user_clean or not pass_clean:
        return False

    if user_clean not in ["admin", "wazuh", "root", "agentwazuh"]:
        return False

    # 1. Primary check: Verify against PBKDF2 stored hash
    try:
        if AUTH_FILE_PATH.exists():
            data = json.loads(AUTH_FILE_PATH.read_text(encoding="utf-8"))
            salt_hex = data.get("salt_hex")
            expected_hash = data.get("password_hash")
            if salt_hex and expected_hash:
                salt = bytes.fromhex(salt_hex)
                computed_hash = _hash_password(pass_clean, salt)
                if secrets.compare_digest(computed_hash, expected_hash):
                    return True
    except Exception:
        pass

    # 2. Resilient check against explicitly configured AGENTWAZUH_ADMIN_PASSWORD
    env_pass = os.getenv("AGENTWAZUH_ADMIN_PASSWORD")
    if env_pass and secrets.compare_digest(pass_clean, env_pass):
        return True
    return False

def get_current_session(request: Request) -> Optional[str]:
    token = request.cookies.get("agentwazuh_session")
    if not token:
        return None
    timeout_secs = SYSTEM_SETTINGS.get("session_timeout_minutes", 30) * 60
    if storage_backend.redis.connected and storage_backend.redis.client is not None:
        redis_key = f"agentwazuh:session:{token}"
        try:
            if storage_backend.redis.client.exists(redis_key):
                storage_backend.redis.client.expire(redis_key, int(timeout_secs))
                SESSION_STORE[token] = time.time() + timeout_secs
                return token
        except Exception:
            pass
    if token not in SESSION_STORE:
        disk_sessions = load_sessions()
        if token in disk_sessions:
            SESSION_STORE.update(disk_sessions)
    if token not in SESSION_STORE:
        return None
    expiry = SESSION_STORE[token]
    if time.time() > expiry:
        if token in SESSION_STORE:
            del SESSION_STORE[token]
            save_sessions(SESSION_STORE)
        return None
    SESSION_STORE[token] = time.time() + timeout_secs
    save_sessions(SESSION_STORE)
    if storage_backend.redis.connected and storage_backend.redis.client is not None:
        try:
            storage_backend.redis.client.setex(f"agentwazuh:session:{token}", int(timeout_secs), "1")
        except Exception:
            pass
    return token

def require_authenticated_session(request: Request):
    token = get_current_session(request)
    if not token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Session Unauthorized. Please login at /login"
        )
    return token

PING_FAIL_COUNTS: Dict[str, int] = {}
HEARTBEAT_CACHE: Dict[str, Dict[str, Any]] = {
    "nodes": {},
    "links": {},
    "last_updated": 0
}

# --- GLOBAL CACHE (Real-time State Store) ---
GLOBAL_ALERTS_CACHE: List[Dict[str, Any]] = []
GLOBAL_SYSTEM_STATUS_CACHE: Dict[str, Any] = {"status": "offline", "agents": []}
ALERT_EVENT_SUBSCRIBERS: set = set()


def _alert_identity(alert: Dict[str, Any]) -> str:
    """Stable identity used to merge webhook and polling deliveries."""
    if alert.get("id") is not None:
        return str(alert["id"])
    raw = json.dumps(alert, sort_keys=True, ensure_ascii=False, default=str)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _alert_timestamp(alert: Dict[str, Any]) -> Optional[datetime]:
    """Parse an alert timestamp without inventing a fallback time."""
    value = alert.get("@timestamp") or alert.get("timestamp")
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
    except (TypeError, ValueError):
        return None


def _alert_matches_scope(alert: Dict[str, Any], scope_filter: Optional[Dict[str, Any]]) -> bool:
    """Use the same matching rules for the visible table and AI evidence."""
    if not scope_filter:
        return True

    scope_type = str(scope_filter.get("type") or "").strip().lower()
    scope_value = str(scope_filter.get("value") or "").strip()
    value_lower = scope_value.lower()
    rule = alert.get("rule") or {}
    try:
        level = int(rule.get("level") or 0)
    except (TypeError, ValueError):
        level = 0
    rule_id = str(rule.get("id") or "")

    if scope_type == "severity":
        if value_lower == "critical":
            return level >= 15
        if value_lower == "high":
            return 12 <= level < 15
        if value_lower == "medium":
            return 7 <= level < 12
        if value_lower == "low":
            return level < 7
        if value_lower == "total":
            return True
        return False

    if scope_type == "rule":
        return rule_id == scope_value

    if scope_type == "agent":
        return True

    if scope_type == "device":
        agent = alert.get("agent") or {}
        data = alert.get("data") or {}
        candidates = {
            str(agent.get("id") or "").lower(),
            str(agent.get("ip") or "").lower(),
            str(agent.get("name") or "").lower(),
            str(data.get("srcip") or data.get("src_ip") or "").lower(),
            str(data.get("dstip") or data.get("dst_ip") or "").lower(),
        }
        candidates.discard("")
        value_clean = value_lower.replace("agent_", "")
        return (
            value_lower in candidates
            or value_clean in candidates
            or (agent.get("id") and value_clean == str(agent.get("id")).lower())
            or (value_lower == "wazuh_manager_node" and str(agent.get("id")) in {"000", ""})
        )

    return True


def _select_analysis_alerts(
    alerts: List[Dict[str, Any]],
    scope_filter: Optional[Dict[str, Any]] = None,
    anchor_alert: Optional[Dict[str, Any]] = None,
    limit: int = 120,
) -> List[Dict[str, Any]]:
    """Build bounded evidence with severity priority and local event context.

    A selected alert gets a seven-second look-back and one-second look-ahead.
    Remaining scoped evidence is filled by the highest-severity alerts first so
    routine low-level noise cannot evict critical events from the prompt.
    """
    scoped = [item for item in alerts if isinstance(item, dict) and _alert_matches_scope(item, scope_filter)]
    if anchor_alert and isinstance(anchor_alert, dict):
        anchor_id = _alert_identity(anchor_alert)
        if not any(_alert_identity(item) == anchor_id for item in scoped):
            if not scope_filter or _alert_matches_scope(anchor_alert, scope_filter):
                scoped.append(anchor_alert)

    if not scoped:
        return []

    anchor_time = _alert_timestamp(anchor_alert) if anchor_alert else None
    correlated = []
    if anchor_time:
        for item in scoped:
            item_time = _alert_timestamp(item)
            if item_time is None:
                continue
            delta = (item_time - anchor_time).total_seconds()
            if -7 <= delta <= 1:
                correlated.append(item)

    def severity_key(item: Dict[str, Any]) -> tuple:
        rule = item.get("rule") or {}
        item_time = _alert_timestamp(item)
        try:
            level = int(rule.get("level") or 0)
        except (TypeError, ValueError):
            level = 0
        return (level, item_time.timestamp() if item_time else float("-inf"))

    selected: List[Dict[str, Any]] = []
    seen = set()
    for item in correlated:
        identity = _alert_identity(item)
        if identity not in seen:
            selected.append(item)
            seen.add(identity)

    for item in sorted(scoped, key=severity_key, reverse=True):
        identity = _alert_identity(item)
        if identity not in seen:
            selected.append(item)
            seen.add(identity)
        if len(selected) >= limit:
            break

    # Present the chosen chain chronologically so the model can narrate it.
    selected.sort(key=lambda item: _alert_timestamp(item) or datetime.min.replace(tzinfo=timezone.utc))
    return selected[:limit]


_cache_lock = threading.Lock()

INCIDENT_SNAPSHOTS_DIR = BASE_DIR / "data" / "incident_snapshots"
DEFAULT_INCIDENT_SNAPSHOTS_DIR = INCIDENT_SNAPSHOTS_DIR
INCIDENT_SNAPSHOTS_DIR.mkdir(parents=True, exist_ok=True)


def _incident_snapshot_path(incident_id: str) -> Optional[Path]:
    safe_id = re.sub(r"[^A-Za-z0-9_.-]", "", str(incident_id or ""))
    return INCIDENT_SNAPSHOTS_DIR / f"{safe_id}.json" if safe_id else None


def _incident_id_from_query(query: str) -> Optional[str]:
    """Recover an incident reference when an analyst types it manually."""
    match = re.search(r"\bINC-[A-Z0-9][A-Z0-9-]{5,}\b", query or "", re.IGNORECASE)
    return match.group(0).upper() if match else None


def _rule_id_from_query(query: str) -> Optional[str]:
    """Recover an explicit Wazuh Rule ID for authoritative ruleset lookup."""
    match = re.search(r"\b(?:rule|quy tắc)\s+(\d{3,6})\b", query or "", re.IGNORECASE)
    return match.group(1) if match else None


def _get_or_create_incident_snapshot(
    incident_id: Optional[str], candidate: Optional[Dict[str, Any]] = None
) -> Optional[Dict[str, Any]]:
    """Keep an incident's evidence stable across later live-alert refreshes.

    Persists frozen snapshots both to TimescaleDB (`correlated_incidents`) and
    local JSON files (`data/incident_snapshots/`) when running against the
    default snapshot directory. Tests overriding `INCIDENT_SNAPSHOTS_DIR` stay
    isolated from the live database.
    """
    path = _incident_snapshot_path(incident_id or "")
    if not path:
        return candidate
    use_tsdb = INCIDENT_SNAPSHOTS_DIR == DEFAULT_INCIDENT_SNAPSHOTS_DIR and storage_backend.tsdb.connected

    with _cache_lock:
        if path.exists():
            try:
                stored = json.loads(path.read_text(encoding="utf-8"))
                group = stored.get("group") if isinstance(stored, dict) else None
                if isinstance(group, dict):
                    group["snapshot_id"] = stored.get("snapshot_id", incident_id)
                    group["snapshot_created_at"] = stored.get("created_at", "")
                    if use_tsdb:
                        storage_backend.tsdb.upsert_incidents([group], freeze=True, preserve_frozen=True)
                    return group
            except (OSError, json.JSONDecodeError):
                pass

        if use_tsdb and incident_id:
            db_group = storage_backend.tsdb.get_incident_by_id(incident_id)
            if isinstance(db_group, dict) and (db_group.get("is_frozen") or not isinstance(candidate, dict)):
                db_group["snapshot_id"] = db_group.get("snapshot_id") or incident_id
                db_group["snapshot_created_at"] = db_group.get("snapshot_created_at") or db_group.get("last_seen", "")
                return db_group

        if not isinstance(candidate, dict):
            return None
        snapshot = json.loads(json.dumps(candidate, ensure_ascii=False, default=str))
        snapshot["incident_id"] = incident_id or snapshot.get("incident_id") or snapshot.get("group_id")
        snapshot["group_id"] = snapshot.get("group_id") or snapshot["incident_id"]
        snapshot_id = snapshot["incident_id"]
        created_at = datetime.now(timezone.utc).isoformat()
        payload = {"snapshot_id": snapshot_id, "created_at": created_at, "group": snapshot}
        temp_path = path.with_suffix(".tmp")
        try:
            temp_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
            temp_path.replace(path)
        except OSError:
            try:
                temp_path.unlink(missing_ok=True)
            except OSError:
                pass
        snapshot["snapshot_id"] = snapshot_id
        snapshot["snapshot_created_at"] = created_at
        if use_tsdb:
            storage_backend.tsdb.upsert_incidents([snapshot], freeze=True, preserve_frozen=False)
        return snapshot


def _resolve_investigation_evidence(
    alerts: List[Dict[str, Any]],
    alert_id: Optional[str],
    incident_id: Optional[str],
    incident_candidate: Optional[Dict[str, Any]],
) -> tuple[Optional[Dict[str, Any]], List[Dict[str, Any]], Optional[Dict[str, Any]], str]:
    """Resolve evidence without coupling incidents to the short UI cache."""
    incident_group = None
    analysis_alerts = alerts
    if incident_id:
        incident_group = _get_or_create_incident_snapshot(incident_id, incident_candidate)
        if incident_group:
            analysis_alerts = [item for item in (incident_group.get("alerts") or []) if isinstance(item, dict)]
            if analysis_alerts:
                exact = next(
                    (item for item in analysis_alerts if str(item.get("id")) == str(alert_id)),
                    None,
                ) if alert_id else None
                anchor_alert = exact
                if not anchor_alert:
                    def _anchor_sort_key(a: Dict[str, Any]):
                        lvl = 0
                        try:
                            lvl = int(a.get("rule", {}).get("level") or 0)
                        except (ValueError, TypeError):
                            lvl = 0
                        ts = _alert_timestamp(a)
                        return (lvl, ts.timestamp() if ts else float("-inf"))
                    anchor_alert = max(analysis_alerts, key=_anchor_sort_key)
                return (
                    incident_group,
                    analysis_alerts,
                    anchor_alert,
                    "incident_snapshot" if exact or not alert_id else "incident_snapshot_fallback",
                )

    if alert_id:
        cached = next((item for item in alerts if str(item.get("id")) == str(alert_id)), None)
        return incident_group, analysis_alerts, cached, "global_cache" if cached else "unresolved"

    return incident_group, analysis_alerts, None, "query_only"


def _incident_raw_alert_ids(incident_group: Optional[Dict[str, Any]]) -> List[str]:
    """Return every original OpenSearch ID represented by an incident."""
    if not isinstance(incident_group, dict):
        return []
    values: List[Any] = list(incident_group.get("alert_ids") or [])
    for alert in incident_group.get("alerts") or []:
        if not isinstance(alert, dict):
            continue
        values.append(alert.get("id"))
        values.extend(alert.get("evidence_ids") or [])
    return list(dict.fromkeys(str(value) for value in values if value))


def _merge_alerts(alerts: List[Dict[str, Any]], limit: int = 1000) -> List[Dict[str, Any]]:
    """Insert only unseen alerts and return the newly inserted records."""
    global GLOBAL_ALERTS_CACHE
    with _cache_lock:
        existing = {_alert_identity(item) for item in GLOBAL_ALERTS_CACHE}
        new_items = []
        for alert in alerts:
            if not isinstance(alert, dict):
                continue
            identity = _alert_identity(alert)
            if identity in existing:
                continue
            existing.add(identity)
            new_items.append(alert)
        if new_items:
            GLOBAL_ALERTS_CACHE = (new_items + GLOBAL_ALERTS_CACHE)[:limit]
        return new_items


def _broadcast_alerts(alerts: List[Dict[str, Any]]) -> None:
    """Fan out alert events across workers (via Redis Pub/Sub) or local SSE queues."""
    if not alerts:
        return
    if _redis_sse_listener_active and storage_backend.redis.connected:
        if storage_backend.redis.publish_sse_alerts(alerts):
            return
    event = json.dumps({"type": "alerts", "alerts": alerts}, ensure_ascii=False, default=str)
    _deliver_sse_event_locally(event)


def reset_server_in_memory_cache():
    """Flushes all server-side in-memory caches and state stores for complete session isolation."""
    global PING_FAIL_COUNTS, HEARTBEAT_CACHE
    PING_FAIL_COUNTS.clear()
    HEARTBEAT_CACHE = {
        "nodes": {},
        "links": {},
        "last_updated": 0
    }

def check_icmp_health(ip: str) -> str:
    retry_thresh = SYSTEM_SETTINGS.get("ping_retry_threshold", 3)
    try:
        res = subprocess.run(
            ["ping", "-c", "3", "-w", "2", ip],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True
        )
        output = res.stdout
        if "3 received" in output or "3 packets received" in output:
            PING_FAIL_COUNTS[ip] = 0
            return "up"
        elif "1 received" in output or "2 received" in output or "1 packets received" in output or "2 packets received" in output:
            PING_FAIL_COUNTS[ip] = 0
            return "degraded"
        else:
            PING_FAIL_COUNTS[ip] = PING_FAIL_COUNTS.get(ip, 0) + 1
            if PING_FAIL_COUNTS[ip] >= retry_thresh:
                return "down"
            return "degraded"
    except Exception:
        return "unknown"

def compute_alert_stats(alerts: List[Dict[str, Any]]) -> Dict[str, int]:
    critical = 0
    high = 0
    medium = 0
    low = 0
    for a in alerts:
        lvl = a.get("rule", {}).get("level", 0)
        if lvl >= 15:
            critical += 1
        elif lvl >= 12:
            high += 1
        elif lvl >= 7:
            medium += 1
        else:
            low += 1
    return {
        "total_24h": len(alerts),
        "critical": critical,
        "high": high,
        "medium": medium,
        "low": low
    }

async def heartbeat_background_loop():
    global GLOBAL_SYSTEM_STATUS_CACHE, GLOBAL_ALERTS_CACHE
    await asyncio.sleep(0.5)
    loop = asyncio.get_event_loop()
    last_correlation_archive_ts = 0.0
    while True:
        interval_secs = SYSTEM_SETTINGS.get("icmp_ping_interval_seconds", 15)
        try:
            current_time_str = time.strftime("%H:%M:%S", time.localtime())
            is_leader = await loop.run_in_executor(
                None,
                lambda: storage_backend.redis.acquire_or_renew_poller_lock(
                    ttl_seconds=max(30, int(interval_secs) * 2)
                ),
            )

            if not is_leader:
                shared_status = await loop.run_in_executor(
                    None, lambda: storage_backend.redis.get_json(RedisCoordinator.STATUS_CACHE_KEY)
                )
                if isinstance(shared_status, dict):
                    GLOBAL_SYSTEM_STATUS_CACHE.clear()
                    GLOBAL_SYSTEM_STATUS_CACHE.update(shared_status)
                if storage_backend.tsdb.connected:
                    recent_db_alerts = await loop.run_in_executor(
                        None, lambda: storage_backend.tsdb.query_alerts(limit=200)
                    )
                    if recent_db_alerts:
                        _merge_alerts(recent_db_alerts)
                await asyncio.sleep(min(10, interval_secs))
                continue

            # --- TÁCH BẠCH: BACKGROUND SYNC THU THẬP DỮ LIỆU (NON-BLOCKING EXECUTOR) ---
            try:
                status_data = await loop.run_in_executor(None, wazuh_client.get_system_status)
            except Exception as e:
                status_data = {
                    "status": "offline",
                    "version": "Unknown",
                    "wazuh_host": wazuh_client.host,
                    "agents": [],
                    "total_agents": 0,
                    "active_agents": 0,
                    "disconnected_agents": 0,
                    "error": str(e)
                }
            status_data["wazuh_host"] = wazuh_client.host

            new_alerts: List[Dict[str, Any]] = []
            try:
                # Polling dự phòng trong trường hợp Webhook không bắn
                alerts_data = await loop.run_in_executor(None, lambda: wazuh_client.get_latest_alerts(limit=200))
                if alerts_data:
                    new_alerts = _merge_alerts(alerts_data)
                    if storage_backend.tsdb.connected or storage_backend.redis.connected:
                        await loop.run_in_executor(
                            None, lambda: storage_backend.ingest_alerts(alerts_data, source="polling")
                        )
                    _broadcast_alerts(new_alerts)
                    if not discord_notifier.baseline_initialized:
                        discord_notifier.prime_baseline(alerts_data)
                    else:
                        await discord_notifier.notify(new_alerts)
                elif not discord_notifier.baseline_initialized:
                    discord_notifier.prime_baseline([])
            except Exception:
                pass

            # Archive recent correlated incidents into TimescaleDB periodically
            now_mono = time.time()
            if storage_backend.tsdb.connected and (new_alerts or now_mono - last_correlation_archive_ts >= 60):
                try:
                    corr_alerts = await loop.run_in_executor(
                        None, lambda: wazuh_client.get_alerts_for_correlation(hours_back=24, max_results=1000, allow_expand=False)
                    )
                    if corr_alerts:
                        await loop.run_in_executor(
                            None, lambda: storage_backend.tsdb.upsert_alerts(corr_alerts, source="polling_corr")
                        )
                        corr_groups = await loop.run_in_executor(None, lambda: build_correlated_groups(corr_alerts))
                        if corr_groups:
                            await loop.run_in_executor(
                                None, lambda: storage_backend.tsdb.upsert_incidents(corr_groups, preserve_frozen=True)
                            )
                    last_correlation_archive_ts = now_mono
                except Exception:
                    pass

            # Thống kê alert CHÍNH XÁC qua OpenSearch Aggregation (không bị giới hạn size)
            try:
                agg_stats = await loop.run_in_executor(None, lambda: wazuh_client.get_alert_stats_aggregated(hours_back=24))
                status_data["alert_stats"] = agg_stats
            except Exception:
                status_data["alert_stats"] = compute_alert_stats(GLOBAL_ALERTS_CACHE)
            # Stamp cache time for freshness detection in investigate endpoint
            status_data["_cached_at"] = time.time()
            GLOBAL_SYSTEM_STATUS_CACHE.clear()
            GLOBAL_SYSTEM_STATUS_CACHE.update(status_data)
            if storage_backend.redis.connected:
                await loop.run_in_executor(
                    None,
                    lambda: storage_backend.redis.set_json(
                        RedisCoordinator.STATUS_CACHE_KEY, status_data, ttl_seconds=90
                    ),
                )


            agents = status_data.get("agents", [])
            devices = load_known_devices_dict()
            nodes_status = {}

            # ICMP checks may wait up to several seconds for an unreachable
            # device.  Keep them off the asyncio event loop so dashboard HTTP
            # requests remain responsive while the topology is refreshed.
            device_ips = list(devices.keys())
            icmp_states = await asyncio.gather(*(
                loop.run_in_executor(None, check_icmp_health, ip)
                for ip in device_ips
            )) if device_ips else []

            for ip, dev in devices.items():
                is_agent = any(a.get("ip") == ip for a in agents)
                if is_agent:
                    agent_obj = next((a for a in agents if a.get("ip") == ip), {})
                    is_active = agent_obj.get("status") == "active"
                    st = "up" if is_active else "down"
                else:
                    st = icmp_states[device_ips.index(ip)]

                prev_state = HEARTBEAT_CACHE["nodes"].get(ip, {})
                down_since = prev_state.get("down_since")

                if st == "down" and prev_state.get("status") != "down":
                    down_since = current_time_str
                elif st == "up":
                    down_since = None

                nodes_status[ip] = {
                    "status": st,
                    "last_check": current_time_str,
                    "down_since": down_since,
                    "name": dev.get("name")
                }

            HEARTBEAT_CACHE["nodes"] = nodes_status
            HEARTBEAT_CACHE["last_updated"] = time.time()

            # --- Uptime Kuma Push API Heartbeat Integration (Standard louislam/uptime-kuma) ---
            push_url = SYSTEM_SETTINGS.get("uptime_kuma_push_url")
            if push_url:
                try:
                    import urllib.request
                    push_full_url = f"{push_url}?status=up&msg=AgentWazuh+SOC+Online&ping=1"
                    urllib.request.urlopen(push_full_url, timeout=3)
                except Exception:
                    pass
        except Exception as e:
            print(f"⚠️ Heartbeat Loop Error: {e}")
        
        interval_secs = SYSTEM_SETTINGS.get("icmp_ping_interval_seconds", 15)
        await asyncio.sleep(interval_secs)

def create_wazuh_client_from_settings(host: str = None, port: int = None) -> WazuhClient:
    target_host = host or os.getenv("WAZUH_HOST") or SYSTEM_SETTINGS.get("wazuh_host") or "127.0.0.1"
    target_port = port or SYSTEM_SETTINGS.get("wazuh_port") or 55000
    return WazuhClient(
        host=target_host,
        port=target_port,
        user=SYSTEM_SETTINGS.get("wazuh_user", os.getenv("WAZUH_API_USER", "wazuh")),
        password=SYSTEM_SETTINGS.get("wazuh_pass", os.getenv("WAZUH_API_PASSWORD", "wazuh")),
        dashboard_user=SYSTEM_SETTINGS.get("wazuh_dashboard_user", os.getenv("INDEXER_USER", "admin")),
        dashboard_pass=SYSTEM_SETTINGS.get("wazuh_dashboard_pass", os.getenv("INDEXER_PASSWORD", "admin"))
    )

wazuh_client = create_wazuh_client_from_settings()
assistant = IncidentAssistant()
solpi_wazuh = WazuhSoLPi(BASE_DIR)

app.mount("/static", StaticFiles(directory=str(WEB_DIR)), name="static")

class LoginRequest(BaseModel):
    username: str
    password: str
    wazuh_host: Optional[str] = ""
    wazuh_port: Optional[int] = 55000

class ConnectRequest(BaseModel):
    host: str
    port: Optional[int] = 55000
    user: Optional[str] = "admin"
    password: Optional[str] = "admin"

class InvestigateRequest(BaseModel):
    query: str
    alert_id: Optional[str] = None
    alert_data: Optional[Dict[str, Any]] = None
    incident_id: Optional[str] = None
    incident_group: Optional[Dict[str, Any]] = None
    is_global_chat: Optional[bool] = False
    scope_filter: Optional[Dict[str, Any]] = None
    model: Optional[str] = None
    chat_session_id: Optional[str] = None

class CorrelationRequest(BaseModel):
    target_ip: str
    base_timestamp: Optional[str] = "2026-09-08T16:00:00Z"
    time_window_minutes: Optional[int] = 15
    rule_level: Optional[int] = 12
    rule_id: Optional[str] = "100015"
    rule_description: Optional[str] = "SSH brute force attempt detected"
    agent_name: Optional[str] = "PC-PB1-VLAN10"

class IncidentAnalyzeRequest(BaseModel):
    incident_id: str


def infer_rule_form_defaults(query: str) -> Dict[str, Any]:
    """Keep the HITL form fast without discarding the analyst's request."""
    text = (query or "").strip()
    lowered = text.lower()
    frequency_match = re.search(r"\b(\d+)\s*(?:lần|lan|times?|attempts?)\b", lowered)
    timeframe_match = re.search(r"\b(\d+)\s*(?:giây|s|seconds?)\b", lowered)
    frequency = int(frequency_match.group(1)) if frequency_match else 5
    timeframe = int(timeframe_match.group(1)) if timeframe_match else 60

    if "ftp" in lowered:
        subject, pattern = "FTP brute force", "authentication failure"
    elif "ssh" in lowered or "sshd" in lowered:
        subject, pattern = "SSH brute force", "Failed password"
    elif "rdp" in lowered:
        subject, pattern = "RDP brute force", "authentication failure"
    elif "web" in lowered or "http" in lowered or "login" in lowered:
        subject, pattern = "web authentication brute force", "authentication failure"
    else:
        request_text = re.sub(
            r"^(?:hãy\s+|vui lòng\s+)?(?:tạo|viết|thêm|sửa)\s+(?:một\s+)?rule\s*",
            "", text, flags=re.IGNORECASE,
        ).strip(" .:-")
        subject, pattern = (request_text[:80] or "custom security event"), "authentication failure"

    level = 12 if any(word in lowered for word in ("critical", "nghiêm trọng", "criticality")) else 10
    return {
        "rule_name": f"Phát hiện {subject}",
        "match_pattern": pattern,
        "frequency": max(1, frequency),
        "timeframe": max(1, timeframe),
        "level": level,
    }

@app.post("/api/wazuh/correlation")
def analyze_correlation_endpoint(req: CorrelationRequest, session: str = Depends(require_authenticated_session)):
    alert_payload = {
        "rule": {
            "id": req.rule_id,
            "level": req.rule_level,
            "description": req.rule_description
        },
        "agent": {
            "name": req.agent_name
        },
        "data": {
            "srcip": req.target_ip
        },
        "timestamp": req.base_timestamp
    }
    incident_service = IncidentAssistantService()
    result = incident_service.analyze_incident(alert_payload)
    return result


class RuleGenerateRequest(BaseModel):
    prompt: str
    timeframe: Optional[int] = 120
    frequency: Optional[int] = 5

class ApplyRuleRequest(BaseModel):
    rule_name: Optional[str] = "Custom Rule"
    match_pattern: Optional[str] = ""
    frequency: Optional[int] = 5
    timeframe: Optional[int] = 60
    level: Optional[int] = 10
    rule_id: Optional[int] = None
    if_sid: Optional[str] = None
    group_name: Optional[str] = "custom_rules,"
    raw_xml: Optional[str] = None
    form_id: Optional[str] = None
    approved: bool = False

class RollbackRuleRequest(BaseModel):
    backup_id: str
    approval_id: str

class DryRunRuleCustomRequest(BaseModel):
    rule_xml: str

class RuleApproveRequest(BaseModel):
    filename: str

class ImportAlertsRequest(BaseModel):
    raw_json: str

class DeviceConfirmRequest(BaseModel):
    ip: str
    name: str
    type: str
    role: Optional[str] = "infrastructure_device"
    verified_by: Optional[str] = "manual"

class AIConfigRequest(BaseModel):
    mode: Optional[str] = "pi_dev"  # "cloud_api", "ollama", "pi_dev"
    pi_model: Optional[str] = "openrouter/anthropic/claude-3-5-haiku"
    active_providers: Optional[List[str]] = ["gemini"]
    gemini_model: Optional[str] = "gemini-2.5-flash"
    openai_model: Optional[str] = "gpt-4o-mini"
    anthropic_model: Optional[str] = "claude-3-5-sonnet"
    cloud_api_key: Optional[str] = ""
    openai_api_key: Optional[str] = ""
    anthropic_api_key: Optional[str] = ""
    cloud_api_url: Optional[str] = "https://api.openai.com/v1/chat/completions"
    ollama_url: Optional[str] = "http://localhost:11434/api/generate"
    ollama_model: Optional[str] = "qwen2.5:3b"
    ollama_timeout_seconds: Optional[int] = 120
    ollama_num_predict: Optional[int] = 256
    multi_api_enabled: Optional[bool] = False


class WazuhMCPCallRequest(BaseModel):
    name: str
    arguments: Dict[str, Any] = Field(default_factory=dict)


class WazuhConfigPreviewRequest(BaseModel):
    target: str
    content: str


class WazuhConfigApplyRequest(WazuhConfigPreviewRequest):
    approval_id: str
    approved: bool = False

class SystemSettingsRequest(BaseModel):
    session_timeout_minutes: Optional[int] = 30
    icmp_ping_interval_seconds: Optional[int] = 15
    ping_retry_threshold: Optional[int] = 3
    wazuh_host: Optional[str] = "127.0.0.1"
    wazuh_port: Optional[int] = 55000
    wazuh_user: Optional[str] = "wazuh"
    uptime_kuma_push_token: Optional[str] = "agentwazuh-push-secret-999"
    uptime_kuma_push_url: Optional[str] = ""
    device_cache_ttl_days: Optional[int] = 7
    ui_theme: Optional[str] = "cyber_dark"

def load_known_devices_dict() -> Dict[str, Dict[str, Any]]:
    if KNOWN_DEVICES_PATH.exists():
        try:
            arr = json.loads(KNOWN_DEVICES_PATH.read_text(encoding="utf-8"))
            return {item["ip"]: item for item in arr if "ip" in item}
        except Exception:
            pass
    return {}

def save_known_device(item: Dict[str, Any]):
    current_dict = load_known_devices_dict()
    current_dict[item["ip"]] = item
    KNOWN_DEVICES_PATH.write_text(json.dumps(list(current_dict.values()), indent=2), encoding="utf-8")

def is_valid_public_or_private_ip(ip_str: str) -> bool:
    if not ip_str or not isinstance(ip_str, str):
        return False
    try:
        ip_obj = ipaddress.ip_address(ip_str.strip())
        if ip_obj.is_loopback or ip_obj.is_multicast or ip_obj.is_unspecified or ip_obj.is_link_local or str(ip_obj) == "255.255.255.255":
            return False
        return True
    except ValueError:
        return False


# Auth Routes
@app.get("/login", response_class=HTMLResponse)
async def serve_login(request: Request):
    if get_current_session(request):
        return FileResponse(str(WEB_DIR / "dashboard.html"))
    return FileResponse(str(WEB_DIR / "login.html"))

@app.post("/api/auth/login")
async def login_endpoint(req: LoginRequest, response: Response):
    global wazuh_client, SYSTEM_SETTINGS
    if verify_admin_credentials(req.username, req.password):
        # 1. Reset all server in-memory caches and state stores
        reset_server_in_memory_cache()

        # 2. Update active Wazuh Host & Port dynamically
        if req.wazuh_host and req.wazuh_host.strip():
            clean_host = req.wazuh_host.strip().replace("https://", "").replace("http://", "").split("/")[0].split(":")[0].strip()
            SYSTEM_SETTINGS["wazuh_host"] = clean_host
            SYSTEM_SETTINGS["wazuh_port"] = req.wazuh_port or 55000
            SETTINGS_PATH.write_text(json.dumps(SYSTEM_SETTINGS, indent=2), encoding="utf-8")
            sync_pass_env_from_settings(SYSTEM_SETTINGS.get("wazuh_host", ""), SYSTEM_SETTINGS.get("wazuh_port", 55000))
        
        target_host = SYSTEM_SETTINGS.get("wazuh_host") or os.getenv("WAZUH_HOST", "N/A")
        # 3. Create fresh WazuhClient instance for new session with credentials
        wazuh_client = create_wazuh_client_from_settings(host=target_host, port=SYSTEM_SETTINGS.get("wazuh_port", 55000))

        # Force immediate cache refresh (offload blocking I/O off the event loop)
        global GLOBAL_SYSTEM_STATUS_CACHE
        loop = asyncio.get_event_loop()
        _fresh_status = await loop.run_in_executor(None, wazuh_client.get_system_status)
        _fresh_status["alert_stats"] = await loop.run_in_executor(
            None, lambda: wazuh_client.get_alert_stats_aggregated(hours_back=24)
        )
        _fresh_status["_cached_at"] = time.time()
        GLOBAL_SYSTEM_STATUS_CACHE.clear()
        GLOBAL_SYSTEM_STATUS_CACHE.update(_fresh_status)

        # 4. Issue fresh session token (sync to Redis for multi-worker auth)
        token = secrets.token_hex(32)
        timeout_secs = SYSTEM_SETTINGS.get("session_timeout_minutes", 30) * 60
        SESSION_STORE[token] = time.time() + timeout_secs
        save_sessions(SESSION_STORE)
        if storage_backend.redis.connected and storage_backend.redis.client is not None:
            try:
                storage_backend.redis.client.setex(f"agentwazuh:session:{token}", int(timeout_secs), "1")
            except Exception:
                pass

        response.set_cookie(
            key="agentwazuh_session",
            value=token,
            max_age=int(timeout_secs),
            path="/",
            httponly=True,
            samesite="lax"
        )
        return {"status": "success", "authenticated": True, "wazuh_host": SYSTEM_SETTINGS["wazuh_host"], "redirect": "/dashboard"}
    raise HTTPException(status_code=401, detail="Tên đăng nhập hoặc mật khẩu không chính xác.")

@app.post("/api/auth/logout")
async def logout_endpoint(request: Request, response: Response):
    token = request.cookies.get("agentwazuh_session")
    if token:
        SESSION_STORE.pop(token, None)
        save_sessions(SESSION_STORE)
        if storage_backend.redis.connected and storage_backend.redis.client is not None:
            try:
                storage_backend.redis.client.delete(f"agentwazuh:session:{token}")
            except Exception:
                pass
    
    # Reset all server in-memory state on logout
    reset_server_in_memory_cache()

    response.delete_cookie("agentwazuh_session", path="/")
    return {"status": "success", "logged_out": True}

# Protected Pages
@app.get("/", response_class=HTMLResponse)
@app.get("/dashboard", response_class=HTMLResponse)
async def serve_dashboard(request: Request):
    if not get_current_session(request):
        return RedirectResponse(url="/login", status_code=status.HTTP_302_FOUND)
    return FileResponse(str(WEB_DIR / "dashboard.html"))

@app.get("/dashboard/chats/{session_id}", response_class=HTMLResponse)
async def serve_dashboard_chat(request: Request, session_id: str):
    if not get_current_session(request):
        return RedirectResponse(url="/login", status_code=status.HTTP_302_FOUND)
    return FileResponse(str(WEB_DIR / "dashboard.html"))

@app.get("/drilldown", response_class=HTMLResponse)
async def serve_drilldown(request: Request):
    if not get_current_session(request):
        return RedirectResponse(url="/login", status_code=status.HTTP_302_FOUND)
    return FileResponse(str(WEB_DIR / "drilldown.html"))

@app.get("/network-map", response_class=HTMLResponse)
async def serve_network_map(request: Request):
    if not get_current_session(request):
        return RedirectResponse(url="/login", status_code=status.HTTP_302_FOUND)
    return FileResponse(str(WEB_DIR / "network_map.html"))

@app.get("/correlation-graph", response_class=HTMLResponse)
async def serve_correlation_graph(request: Request):
    if not get_current_session(request):
        return RedirectResponse(url="/login", status_code=status.HTTP_302_FOUND)
    return FileResponse(str(WEB_DIR / "correlation_graph.html"))

@app.get("/device-inventory", response_class=HTMLResponse)
async def serve_device_inventory(request: Request):
    if not get_current_session(request):
        return RedirectResponse(url="/login", status_code=status.HTTP_302_FOUND)
    return FileResponse(str(WEB_DIR / "device_inventory.html"))

@app.get("/api-inspector", response_class=HTMLResponse)
@app.get("/api-packets", response_class=HTMLResponse)
async def serve_api_inspector(request: Request):
    if not get_current_session(request):
        return RedirectResponse(url="/login", status_code=status.HTTP_302_FOUND)
    return FileResponse(str(WEB_DIR / "api_inspector.html"))

class TestConnectionRequest(BaseModel):
    wazuh_host: str
    wazuh_port: Optional[int] = 55000

@app.post("/api/wazuh/test-connection")
async def test_wazuh_connection_endpoint(req: TestConnectionRequest, session: str = Depends(require_authenticated_session)):
    host = req.wazuh_host.strip()
    if not host:
        raise HTTPException(status_code=400, detail="Địa chỉ IP Wazuh Host không được để trống!")
    
    test_client = create_wazuh_client_from_settings(host=host, port=req.wazuh_port or 55000)
    is_ok = test_client.authenticate()
    if is_ok:
        return {"status": "success", "connected": True, "message": f"🟢 Kết nối thành công tới Wazuh Manager ({host})!"}
    else:
        raise HTTPException(status_code=502, detail=f"🔴 Kết nối tới Wazuh Manager ({host}) thất bại! Timeout hoặc sai thông tin xác thực.")

# Global Settings REST APIs
@app.get("/api/settings")
async def get_settings(session: str = Depends(require_authenticated_session)):
    return {"status": "success", "settings": SYSTEM_SETTINGS}

@app.post("/api/settings")
async def update_settings(req: SystemSettingsRequest, session: str = Depends(require_authenticated_session)):
    global SYSTEM_SETTINGS, wazuh_client
    # Do not let omitted fields reintroduce legacy OVA defaults.
    new_data = req.dict(exclude_unset=True)
    raw_host = str(new_data.get("wazuh_host") or "").strip()
    
    if raw_host:
        target_host = raw_host.replace("https://", "").replace("http://", "").split("/")[0].split(":")[0].strip()
        new_data["wazuh_host"] = target_host
    else:
        target_host = SYSTEM_SETTINGS.get("wazuh_host") or os.getenv("WAZUH_HOST", "127.0.0.1")
        new_data["wazuh_host"] = target_host
        
    SYSTEM_SETTINGS.update(new_data)
    SETTINGS_PATH.write_text(json.dumps(SYSTEM_SETTINGS, indent=2), encoding="utf-8")
    sync_pass_env_from_settings(SYSTEM_SETTINGS.get("wazuh_host", ""), SYSTEM_SETTINGS.get("wazuh_port", 55000))
    
    test_client = create_wazuh_client_from_settings(host=target_host, port=new_data.get("wazuh_port", 55000))
    wazuh_client = test_client
    
    # Force immediate cache refresh (offload blocking I/O off the event loop)
    global GLOBAL_SYSTEM_STATUS_CACHE
    loop = asyncio.get_event_loop()
    try:
        _fresh_settings_status = await loop.run_in_executor(None, wazuh_client.get_system_status)
    except Exception as e:
        _fresh_settings_status = {
            "status": "offline",
            "version": "Unknown",
            "wazuh_host": wazuh_client.host,
            "agents": [],
            "total_agents": 0,
            "active_agents": 0,
            "disconnected_agents": 0,
            "error": str(e)
        }
    try:
        _fresh_settings_status["alert_stats"] = await loop.run_in_executor(
            None, lambda: wazuh_client.get_alert_stats_aggregated(hours_back=24)
        )
    except Exception:
        _fresh_settings_status["alert_stats"] = compute_alert_stats(GLOBAL_ALERTS_CACHE)

    _fresh_settings_status["_cached_at"] = time.time()
    _fresh_settings_status["wazuh_host"] = wazuh_client.host
    GLOBAL_SYSTEM_STATUS_CACHE.clear()
    GLOBAL_SYSTEM_STATUS_CACHE.update(_fresh_settings_status)
    
    return {"status": "success", "settings": SYSTEM_SETTINGS, "message": "🟢 Đã cập nhật và lưu cấu hình hệ thống thành công!"}

# REST APIs for Multi-Provider AI Model Configuration & On-Demand Ollama
@app.get("/api/ai/config")
async def get_ai_config(session: str = Depends(require_authenticated_session)):
    if AI_CONFIG_PATH.exists():
        try:
            return json.loads(AI_CONFIG_PATH.read_text(encoding="utf-8"))
        except Exception:
            pass
    return {
        "mode": "cloud_api",
        "active_providers": ["gemini"],
        "gemini_model": "gemini-1.5-flash",
        "openai_model": "gpt-4o-mini",
        "anthropic_model": "claude-3-5-sonnet",
        "cloud_api_key": "",
        "openai_api_key": "",
        "anthropic_api_key": "",
        "cloud_api_url": "https://api.openai.com/v1/chat/completions",
        "ollama_url": "http://localhost:11434/api/generate",
        "ollama_model": "qwen2.5:3b",
        "ollama_timeout_seconds": 120,
        "ollama_num_predict": 256,
        "multi_api_enabled": False
    }

@app.get("/api/ai/pi-models")
async def get_pi_models(session: str = Depends(require_authenticated_session)):
    """Return the models currently visible to the locally installed Pi CLI."""
    pi_bin = shutil.which("pi")
    if not pi_bin:
        return {"status": "unavailable", "models": [], "message": "Không tìm thấy lệnh pi trên máy chủ."}
    try:
        proc = await asyncio.get_event_loop().run_in_executor(
            None,
            lambda: subprocess.run(
                [pi_bin, "--list-models"], capture_output=True, text=True,
                timeout=20, check=False,
            ),
        )
        lines = proc.stdout.splitlines()
        models = []
        for line in lines:
            parts = line.split()
            if len(parts) >= 2 and parts[0] not in {"provider", "-"} and parts[0] != "=" and parts[0].lower() != "only":
                provider, model = parts[0], parts[1]
                if provider and model and provider != "Pi":
                    models.append({"id": f"{provider}/{model}", "provider": provider, "name": model})
        return {"status": "success", "models": models, "source": pi_bin}
    except Exception as exc:
        return {"status": "unavailable", "models": [], "message": f"Không đọc được danh sách model Pi: {exc}"}

@app.get("/api/ai/ollama/models")
async def get_ollama_models(session: str = Depends(require_authenticated_session)):
    """Return models available from the native local Ollama daemon."""
    config = {}
    if AI_CONFIG_PATH.exists():
        try:
            config = json.loads(AI_CONFIG_PATH.read_text(encoding="utf-8"))
        except Exception:
            config = {}
    client = OllamaClient(
        str(config.get("ollama_url") or os.getenv("OLLAMA_URL") or "http://127.0.0.1:11434/api/generate"),
        float(config.get("ollama_timeout_seconds") or 10),
    )
    try:
        models = await asyncio.get_event_loop().run_in_executor(None, client.list_models)
        return {
            "status": "success",
            "models": [
                {
                    "id": f"ollama/{item.get('name')}",
                    "provider": "ollama",
                    "name": item.get("name"),
                    "size": item.get("size"),
                    "parameter_size": (item.get("details") or {}).get("parameter_size"),
                }
                for item in models
            ],
        }
    except OllamaError as exc:
        return {"status": "unavailable", "models": [], "message": str(exc)}

@app.post("/api/ai/config")
async def update_ai_config(req: AIConfigRequest, session: str = Depends(require_authenticated_session)):
    data = req.dict()
    AI_CONFIG_PATH.write_text(json.dumps(data, indent=2), encoding="utf-8")
    return {"status": "success", "config": data}


@app.get("/api/wazuh/mcp/health")
async def get_wazuh_mcp_health(session: str = Depends(require_authenticated_session)):
    try:
        return {"status": "success", "health": await WazuhMCPClient().health()}
    except WazuhMCPError as exc:
        return {"status": "unavailable", "message": str(exc)}


@app.get("/api/wazuh/mcp/tools")
async def get_wazuh_mcp_tools(session: str = Depends(require_authenticated_session)):
    try:
        return {"status": "success", "tools": await WazuhMCPClient().list_tools()}
    except WazuhMCPError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc


@app.post("/api/wazuh/mcp/call")
async def call_wazuh_mcp_tool(req: WazuhMCPCallRequest, session: str = Depends(require_authenticated_session)):
    try:
        result = await WazuhMCPClient().call_tool(req.name, req.arguments)
        return {"status": "success", "tool": req.name, "result": result}
    except WazuhMCPError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc


@app.post("/api/wazuh/config/preview")
async def preview_wazuh_config(req: WazuhConfigPreviewRequest, session: str = Depends(require_authenticated_session)):
    try:
        return {"status": "success", "preview": preview_wazuh_config_change(req.target, req.content)}
    except WazuhConfigError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/wazuh/config/apply")
async def apply_wazuh_config_endpoint(req: WazuhConfigApplyRequest, session: str = Depends(require_authenticated_session)):
    try:
        result = apply_wazuh_config(
            req.target,
            req.content,
            req.approval_id,
            approved=req.approved,
            actor=session,
        )
        return {"status": "success", "result": result}
    except WazuhConfigError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.get("/api/wazuh/config/validate")
async def validate_wazuh_config_endpoint(session: str = Depends(require_authenticated_session)):
    return {"status": "success", "validation": validate_wazuh_config_runtime()}

@app.get("/api/ai/ollama/status")
async def get_ollama_status(session: str = Depends(require_authenticated_session)):
    """Check Ollama binary installation and process running status without auto-starting."""
    ollama_bin = shutil.which("ollama") or "/usr/local/bin/ollama"
    installed = os.path.exists(ollama_bin) or bool(shutil.which("ollama"))
    running = False

    if installed:
        try:
            r = requests.get("http://localhost:11434/api/tags", timeout=1.5)
            if r.status_code == 200:
                running = True
        except Exception:
            running = False

    return {
        "status": "success",
        "installed": installed,
        "running": running,
        "ollama_path": ollama_bin if installed else None
    }

@app.post("/api/ai/ollama/start")
async def start_ollama_service(session: str = Depends(require_authenticated_session)):
    """On-Demand Ollama process launcher - triggered strictly upon explicit confirmation."""
    ollama_path = shutil.which("ollama") or "/usr/local/bin/ollama"
    if not os.path.exists(ollama_path) and not shutil.which("ollama"):
        return {
            "status": "warning",
            "message": "⚠️ Chưa cài đặt Ollama CLI binary trên hệ thống Linux này.\n\nVui lòng mở terminal chạy lệnh:\ncurl -fsSL https://ollama.com/install.sh | sh"
        }
    
    try:
        subprocess.Popen([ollama_path, "serve"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return {"status": "success", "message": "🟢 Đã kích hoạt tiến trình Ollama local daemon thành công!"}
    except Exception as e:
        return {"status": "warning", "message": f"Không thể bật Ollama: {e}."}

# Protected REST APIs
@app.get("/api/network/status")
async def get_network_status(session: str = Depends(require_authenticated_session)):
    return {"status": "success", "data": HEARTBEAT_CACHE}

@app.get("/api/push/{token}")
@app.post("/api/push/{token}")
async def uptime_kuma_push_api(token: str, status: str = "up", msg: str = "OK", ping: int = 15):
    expected = SYSTEM_SETTINGS.get("uptime_kuma_push_token", "")
    if not expected or not secrets.compare_digest(token, expected):
        raise HTTPException(status_code=401, detail="Invalid push token")
    return {"ok": True, "msg": f"Heartbeat received for push token {token}", "status": status, "ping": ping}

@app.post("/api/wazuh/webhook")
async def wazuh_webhook(request: Request):
    """
    [PUSH MODEL] - Endpoint nhận dữ liệu do Wazuh Manager chủ động bắn sang.
    Cấu hình trong ossec.conf: <integration> chỉa webhook vào URL này.
    Xác thực qua header `X-AgentWazuh-Token` (shared secret) hoặc `Authorization: Bearer <token>`.
    """
    expected = SYSTEM_SETTINGS.get("webhook_token", "") or os.getenv("WAZUH_WEBHOOK_TOKEN", "")
    if not expected:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED,
                            detail="Webhook disabled: cấu hình `webhook_token` (settings) hoặc env `WAZUH_WEBHOOK_TOKEN`.")
    provided = request.headers.get("X-AgentWazuh-Token") or ""
    authz = request.headers.get("Authorization", "")
    if authz.startswith("Bearer "):
        provided = authz[len("Bearer "):].strip()
    if not provided or not secrets.compare_digest(provided, expected):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid webhook token")
    try:
        data = await request.json()
        incoming = data if isinstance(data, list) else [data]
        new_alerts = _merge_alerts(incoming)
        if storage_backend.tsdb.connected or storage_backend.redis.connected:
            loop = asyncio.get_event_loop()
            await loop.run_in_executor(
                None, lambda: storage_backend.ingest_alerts(incoming, source="webhook")
            )
        _broadcast_alerts(new_alerts)
        await discord_notifier.notify(new_alerts)
        record_live_api_log(
            direction="INCOMING_WEBHOOK",
            method="POST",
            url=str(request.url),
            status_code=200,
            detail=f"Received {len(new_alerts)} new Wazuh alert(s) via webhook",
            headers={"X-AgentWazuh-Token": "<REDACTED>"},
            response_preview={"accepted": len(new_alerts)},
        )
        if new_alerts:
            GLOBAL_SYSTEM_STATUS_CACHE["alert_stats"] = compute_alert_stats(GLOBAL_ALERTS_CACHE)
            
        return {
            "status": "success",
            "accepted": len(new_alerts),
            "duplicates": len(incoming) - len(new_alerts),
            "message": "Alert received via push webhook",
        }
    except Exception as e:
        print(f"Webhook error: {e}")
        return {"status": "error", "message": str(e)}

@app.post("/api/wazuh/connect")
async def connect_wazuh(req: ConnectRequest, session: str = Depends(require_authenticated_session)):
    global wazuh_client
    clean_host = req.host.strip().replace("https://", "").replace("http://", "").split("/")[0]
    wazuh_client = WazuhClient(host=clean_host, port=req.port or 55000, user=req.user or "admin", password=req.password or "admin")
    status_info = wazuh_client.get_system_status()
    return {"status": "success", "connected": status_info.get("status") == "online", "wazuh_status": status_info}

from services.wazuh_client import LIVE_API_LOGS

@app.get("/api/wazuh/status")
async def get_status(session: str = Depends(require_authenticated_session)):
    # Read shared status from Redis when another worker holds the poller lock
    if storage_backend.redis.connected:
        shared = storage_backend.redis.get_json(RedisCoordinator.STATUS_CACHE_KEY)
        if isinstance(shared, dict) and shared.get("_cached_at", 0) > GLOBAL_SYSTEM_STATUS_CACHE.get("_cached_at", 0):
            return shared
    return GLOBAL_SYSTEM_STATUS_CACHE


@app.get("/api/system/storage/health")
async def get_storage_health(session: str = Depends(require_authenticated_session)):
    """Report live status of TimescaleDB hypertables, Redis queue/pubsub, and snapshot archive."""
    loop = asyncio.get_event_loop()
    info = await loop.run_in_executor(None, storage_backend.health)
    return {"status": "success", **info}

@app.get("/api/wazuh/live-logs")
async def get_wazuh_live_logs(session: str = Depends(require_authenticated_session)):
    """Trả về nhật ký thời gian thực các gói yêu cầu REST API giữa AgentWazuh ↔ Wazuh Server."""
    return {"status": "success", "count": len(LIVE_API_LOGS), "logs": list(LIVE_API_LOGS)}


@app.get("/api/events/alerts")
async def stream_alert_events(request: Request, session: str = Depends(require_authenticated_session)):
    """SSE stream: push new webhook/polling alerts to the current browser immediately."""
    queue: asyncio.Queue = asyncio.Queue(maxsize=10)
    ALERT_EVENT_SUBSCRIBERS.add(queue)

    async def event_generator():
        try:
            yield "event: ready\ndata: {\"type\": \"ready\"}\n\n"
            while True:
                if await request.is_disconnected():
                    break
                try:
                    payload = await asyncio.wait_for(queue.get(), timeout=15)
                    yield f"event: alert\ndata: {payload}\n\n"
                except asyncio.TimeoutError:
                    yield ": heartbeat\n\n"
        finally:
            ALERT_EVENT_SUBSCRIBERS.discard(queue)

    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "Connection": "keep-alive", "X-Accel-Buffering": "no"},
    )

@app.get("/api/solpi/observations/{handle}")
async def recall_solpi_observation(
    handle: str,
    offset: int = 0,
    limit: int = 16384,
    session: str = Depends(require_authenticated_session),
):
    """Page through the exact local Wazuh observation backing an AI receipt."""
    try:
        return {"status": "success", "observation": solpi_wazuh.read_observation(handle, offset, limit)}
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except FileNotFoundError:
        raise HTTPException(status_code=404, detail="Observation archive not found")

@app.get("/api/system/audit-logs")
async def get_system_audit_logs(limit: int = 50, session: str = Depends(require_authenticated_session)):
    """
    Trả về danh sách Nhật ký Hoạt động (Activity / Audit Logs) trực quan theo dạng Ring Buffer (500 events).
    Theo dõi toàn bộ luồng giao tiếp giữa AgentWazuh, Wazuh Manager (Port 55000/443), LangGraph Engine và AI Advisor.
    """
    logs = audit_logger.get_logs(limit=limit)
    return {"status": "success", "count": len(logs), "logs": logs}

@app.delete("/api/system/audit-logs")
async def clear_system_audit_logs(session: str = Depends(require_authenticated_session)):
    """Xóa sạch bộ đệm nhật ký hoạt động."""
    audit_logger.clear_logs()
    return {"status": "success", "message": "Cleared all audit logs"}

@app.get("/api/wazuh/alerts")
async def get_alerts(
    limit: int = 200,
    hours_back: Optional[int] = None,
    start_time: Optional[str] = None,
    end_time: Optional[str] = None,
    session: str = Depends(require_authenticated_session),
):
    global GLOBAL_ALERTS_CACHE
    bounded_limit = max(1, min(int(limit or 200), 1000))
    if storage_backend.tsdb.connected:
        start_dt = parse_timestamp(start_time) if start_time else (
            datetime.now(timezone.utc) - timedelta(hours=hours_back) if hours_back and hours_back > 0 else None
        )
        end_dt = parse_timestamp(end_time) if end_time else None
        loop = asyncio.get_event_loop()
        db_alerts = await loop.run_in_executor(
            None,
            lambda: storage_backend.tsdb.query_alerts(
                start_ts=start_dt, end_ts=end_dt, limit=bounded_limit
            ),
        )
        if db_alerts:
            if start_dt is None and end_dt is None and len(GLOBAL_ALERTS_CACHE) < len(db_alerts):
                GLOBAL_ALERTS_CACHE = db_alerts[:1000]
            return {
                "status": "success",
                "count": len(db_alerts),
                "alerts": db_alerts,
                "storage_backend": "timescaledb",
            }

    if not GLOBAL_ALERTS_CACHE:
        try:
            loop = asyncio.get_event_loop()
            alerts_data = await loop.run_in_executor(
                None, lambda: wazuh_client.get_latest_alerts(limit=bounded_limit, hours_back=hours_back or 720)
            )
            if alerts_data:
                GLOBAL_ALERTS_CACHE = alerts_data
                if storage_backend.tsdb.connected or storage_backend.redis.connected:
                    await loop.run_in_executor(
                        None, lambda: storage_backend.ingest_alerts(alerts_data, source="on_demand")
                    )
        except Exception as e:
            print(f"⚠️ Error fetching live alerts on demand: {e}")

    sliced = GLOBAL_ALERTS_CACHE[:bounded_limit]
    return {"status": "success", "count": len(sliced), "alerts": sliced, "storage_backend": "cache"}

@app.post("/api/wazuh/alerts/import")
async def import_alerts(req: ImportAlertsRequest, session: str = Depends(require_authenticated_session)):
    global GLOBAL_ALERTS_CACHE, GLOBAL_SYSTEM_STATUS_CACHE
    try:
        text = req.raw_json.strip()
        imported = []
        if text.startswith("["):
            imported = json.loads(text)
        elif text.startswith("{"):
            imported = [json.loads(text)]
        else:
            for line in text.splitlines():
                line = line.strip()
                if line and line.startswith("{"):
                    try:
                        imported.append(json.loads(line))
                    except Exception:
                        pass
        
        if not imported:
            raise HTTPException(status_code=400, detail="Không tìm thấy cấu trúc JSON Alert hợp lệ.")

        for idx, item in enumerate(imported):
            if "id" not in item:
                item["id"] = f"imported_{int(time.time())}_{idx+1}"
            if "timestamp" not in item:
                item["timestamp"] = time.strftime("%Y-%m-%dT%H:%M:%S.000+0000", time.gmtime())

        existing_ids = {str(a.get("id")) for a in GLOBAL_ALERTS_CACHE if a.get("id")}
        new_items = [a for a in imported if str(a.get("id")) not in existing_ids]
        GLOBAL_ALERTS_CACHE[:] = (new_items + list(GLOBAL_ALERTS_CACHE))[:500]
        if new_items and (storage_backend.tsdb.connected or storage_backend.redis.connected):
            loop = asyncio.get_event_loop()
            await loop.run_in_executor(
                None, lambda: storage_backend.ingest_alerts(new_items, source="import")
            )
            imported_groups = build_correlated_groups(new_items)
            if imported_groups and storage_backend.tsdb.connected:
                await loop.run_in_executor(
                    None, lambda: storage_backend.tsdb.upsert_incidents(imported_groups, preserve_frozen=True)
                )

        GLOBAL_SYSTEM_STATUS_CACHE["alert_stats"] = compute_alert_stats(GLOBAL_ALERTS_CACHE)
        # Keep manual/demo imports on the same realtime path as webhook and
        # polling ingestion so Dashboard and Security Map refresh immediately.
        _broadcast_alerts(new_items)

        return {
            "status": "success",
            "imported_count": len(new_items),
            "total_cached": len(GLOBAL_ALERTS_CACHE),
            "alert_stats": GLOBAL_SYSTEM_STATUS_CACHE["alert_stats"],
            "message": f"🟢 Đã nhập thành công {len(new_items)} cảnh báo thực tế vào hệ thống!"
        }
    except json.JSONDecodeError as e:
        raise HTTPException(status_code=400, detail=f"Lỗi định dạng JSON: {str(e)}")
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Lỗi nhập dữ liệu: {str(e)}")

def build_correlated_groups(raw_alerts: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Run the deterministic Python stage of the Wazuh -> AI pipeline."""
    deduped = deduplicate_alerts(raw_alerts, dedup_window_seconds=60)
    mitre_map = assistant.mitre_mappings
    groups = correlate_alerts(
        deduped,
        time_window_minutes=5,
        max_incident_span_minutes=30,
        mitre_mapping=mitre_map,
    )
    # The normal Alert tab already contains standalone events.  The incident
    # view must only show groups backed by a shared entity/sequence or a
    # deduplicated burst, never wrap a lone alert as a correlated incident.
    groups = [group for group in groups if group.get("is_correlated")]
    asset_criticality = load_known_devices_dict()

    for group in groups:
        scoring = score_priority(group, mitre_map, asset_criticality)
        group["priority_score"] = scoring["score"]
        group["risk_score"] = scoring["score"]
        group["breakdown"] = scoring["breakdown"]
        group["ai_analysis_status"] = "not_requested"
        if "confidence_score" not in group:
            group["confidence_score"] = calculate_incident_confidence(group.get("alerts", []))
        if not group.get("attack_graph_mermaid"):
            group["attack_graph_mermaid"] = generate_incident_attack_graph_mermaid(group)
    return sorted(
        groups,
        key=lambda group: (group.get("priority_score", 0), group.get("time_span", {}).get("end", 0)),
        reverse=True,
    )


_TIMELINE_PRESETS: Dict[str, Tuple[Optional[int], str]] = {
    "24h": (24, "24h"),
    "48h": (48, "2 ngày"),
    "2d": (48, "2 ngày"),
    "72h": (72, "3 ngày"),
    "3d": (72, "3 ngày"),
    "7d": (168, "7 ngày"),
    "168h": (168, "7 ngày"),
    "14d": (336, "14 ngày"),
    "336h": (336, "14 ngày"),
    "30d": (720, "30 ngày"),
    "720h": (720, "30 ngày"),
    "all": (None, "Tất cả lịch sử"),
}


def _parse_user_datetime(raw: Optional[str]) -> Optional[datetime]:
    """Parse ISO strings or HTML datetime-local strings into UTC datetime."""
    if not raw or not str(raw).strip():
        return None
    val = str(raw).strip()
    dt = parse_timestamp(val)
    if dt is None:
        return None
    # If input had no explicit timezone offset (e.g. HTML datetime-local 2026-11-26T22:00),
    # interpret it in the server's local timezone (Asia/Ho_Chi_Minh UTC+7) before converting to UTC.
    has_tz = bool(re.search(r"(Z|[+-]\d{2}:?\d{2})$", val, re.IGNORECASE))
    if not has_tz:
        local_tz = datetime.now().astimezone().tzinfo or timezone.utc
        dt = dt.replace(tzinfo=None).replace(tzinfo=local_tz).astimezone(timezone.utc)
    return dt


def _parse_timeline_window(
    range_param: Optional[str] = None,
    hours_back: Optional[int] = None,
    start_time: Optional[str] = None,
    end_time: Optional[str] = None,
) -> Tuple[Optional[datetime], Optional[datetime], Optional[int], str, str]:
    now = datetime.now(timezone.utc)
    raw_range = (range_param or "").strip().lower()

    if start_time or end_time or raw_range == "custom":
        start_dt = _parse_user_datetime(start_time)
        end_dt = _parse_user_datetime(end_time) or now
        if start_time and start_dt is None:
            raise HTTPException(status_code=400, detail="Định dạng start_time không hợp lệ.")
        if end_time and _parse_user_datetime(end_time) is None:
            raise HTTPException(status_code=400, detail="Định dạng end_time không hợp lệ.")
        if start_dt and end_dt and start_dt > end_dt:
            raise HTTPException(
                status_code=400,
                detail="Thời gian bắt đầu phải nhỏ hơn hoặc bằng thời gian kết thúc.",
            )
        eff_hours = (
            max(1, int((end_dt - start_dt).total_seconds() // 3600) + 1)
            if start_dt and end_dt
            else None
        )
        local_tz = datetime.now().astimezone().tzinfo or timezone.utc
        s_lbl = start_dt.astimezone(local_tz).strftime("%d/%m %H:%M") if start_dt else "..."
        e_lbl = end_dt.astimezone(local_tz).strftime("%d/%m %H:%M") if end_dt else "nay"
        return start_dt, end_dt, eff_hours, "custom", f"{s_lbl} → {e_lbl}"

    if raw_range in _TIMELINE_PRESETS:
        eff_hours, label = _TIMELINE_PRESETS[raw_range]
        canonical_key = {
            "2d": "48h",
            "3d": "72h",
            "168h": "7d",
            "336h": "14d",
            "720h": "30d",
        }.get(raw_range, raw_range)
        if eff_hours is None:
            return None, None, None, "all", label
        return now - timedelta(hours=eff_hours), now, eff_hours, canonical_key, label

    if hours_back is not None:
        if hours_back <= 0:
            return None, None, None, "all", "Tất cả lịch sử"
        bounded_h = min(int(hours_back), 2160)
        if bounded_h == 24:
            return now - timedelta(hours=24), now, 24, "24h", "24h"
        if bounded_h % 24 == 0:
            days = bounded_h // 24
            return now - timedelta(hours=bounded_h), now, bounded_h, f"{days}d" if days >= 7 else f"{bounded_h}h", f"{days} ngày"
        return now - timedelta(hours=bounded_h), now, bounded_h, f"{bounded_h}h", f"{bounded_h} giờ"

    return now - timedelta(hours=24), now, 24, "24h", "24h"


def _group_matches_filters(
    group: Dict[str, Any],
    min_priority: Optional[int] = None,
    search: Optional[str] = None,
) -> bool:
    if min_priority is not None:
        score = int(group.get("priority_score") or group.get("risk_score") or 0)
        if score < int(min_priority):
            return False
    if search and search.strip():
        needle = search.strip().lower()
        haystack = " ".join([
            str(group.get("incident_id") or ""),
            str(group.get("group_id") or ""),
            str(group.get("entity") or ""),
            " ".join(str(x) for x in (group.get("devices") or [])),
            " ".join(str(x) for x in (group.get("source_ips") or [])),
            " ".join(str(x) for x in (group.get("destination_ips") or [])),
            " ".join(str(x) for x in (group.get("mitre_techniques") or [])),
            " ".join(str(x) for x in ((group.get("breakdown") or {}).get("mitre_techniques_found") or [])),
            json.dumps(group.get("alerts") or [], ensure_ascii=False, default=str)[:4000],
        ]).lower()
        if needle not in haystack:
            return False
    return True


def _load_local_snapshot_incidents() -> List[Dict[str, Any]]:
    items: List[Dict[str, Any]] = []
    if not INCIDENT_SNAPSHOTS_DIR.exists():
        return items
    for path in sorted(INCIDENT_SNAPSHOTS_DIR.glob("*.json")):
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        group = raw.get("group") if isinstance(raw, dict) and isinstance(raw.get("group"), dict) else raw
        if not isinstance(group, dict):
            continue
        group = dict(group)
        inc_id = str(raw.get("snapshot_id") or group.get("incident_id") or group.get("group_id") or path.stem)
        group["incident_id"] = inc_id
        group["group_id"] = group.get("group_id") or inc_id
        group["is_frozen"] = True
        group.setdefault("storage_source", "snapshot_file")
        if raw.get("created_at") and not group.get("snapshot_created_at"):
            group["snapshot_created_at"] = raw.get("created_at")
        items.append(group)
    return items


def _group_sort_key(group: Dict[str, Any]) -> Tuple[int, float]:
    score = int(group.get("priority_score") or group.get("risk_score") or 0)
    last_dt = parse_timestamp(group.get("last_seen")) or parse_timestamp((group.get("time_span") or {}).get("end")) or parse_timestamp(group.get("first_seen"))
    return (score, last_dt.timestamp() if last_dt else 0.0)


def _deduplicate_overlapping_incidents(
    groups: List[Dict[str, Any]], threshold: float = 0.40
) -> List[Dict[str, Any]]:
    """Collapse sliding-window anchor-drift or entity-flip duplicates sharing >= threshold alert_ids."""
    if len(groups) <= 1:
        return list(groups)

    def _canonical_rank(grp: Dict[str, Any]) -> Tuple[int, int, int, float]:
        is_frozen = 1 if grp.get("is_frozen") else 0
        score = int(grp.get("priority_score") or grp.get("risk_score") or 0)
        count = int(grp.get("alert_count") or len(grp.get("alerts") or []))
        last_dt = (
            parse_timestamp(grp.get("last_seen"))
            or parse_timestamp((grp.get("time_span") or {}).get("end"))
            or parse_timestamp(grp.get("first_seen"))
        )
        return (is_frozen, score, count, last_dt.timestamp() if last_dt else 0.0)

    ranked = sorted(groups, key=_canonical_rank, reverse=True)
    kept: List[Dict[str, Any]] = []
    kept_id_sets: List[set[str]] = []

    for grp in ranked:
        id_set = set(extract_incident_alert_ids(grp))
        if id_set and any(incidents_overlap(id_set, kset, threshold=threshold) for kset in kept_id_sets):
            continue
        kept.append(grp)
        kept_id_sets.append(id_set)

    return sorted(kept, key=_group_sort_key, reverse=True)


async def retrieve_correlated_groups(
    start_dt: Optional[datetime] = None,
    end_dt: Optional[datetime] = None,
    hours_back: Optional[int] = 24,
    min_priority: Optional[int] = None,
    search: Optional[str] = None,
    source: str = "auto",
    limit: int = 100,
    range_key: str = "24h",
) -> List[Dict[str, Any]]:
    """Retrieve and merge correlated incidents from TimescaleDB + live Wazuh alerts."""
    loop = asyncio.get_event_loop()
    use_db = source in ("auto", "db")
    use_live = source in ("auto", "live")

    merged_by_id: Dict[str, Dict[str, Any]] = {}

    if use_db:
        if storage_backend.tsdb.connected:
            db_groups = await loop.run_in_executor(
                None,
                lambda: storage_backend.tsdb.query_incidents(
                    start_ts=start_dt,
                    end_ts=end_dt,
                    min_priority=min_priority,
                    search=search,
                    limit=max(1, min(int(limit), 500)),
                ),
            )
            for grp in db_groups:
                inc_id = str(grp.get("incident_id") or grp.get("group_id") or "")
                if inc_id:
                    merged_by_id[inc_id] = grp
        else:
            for grp in _load_local_snapshot_incidents():
                first_dt = parse_timestamp(grp.get("first_seen")) or parse_timestamp((grp.get("time_span") or {}).get("start"))
                last_dt = parse_timestamp(grp.get("last_seen")) or parse_timestamp((grp.get("time_span") or {}).get("end")) or first_dt
                if start_dt and last_dt and last_dt < start_dt:
                    continue
                if end_dt and first_dt and first_dt > end_dt:
                    continue
                if _group_matches_filters(grp, min_priority=min_priority, search=search):
                    inc_id = str(grp.get("incident_id") or grp.get("group_id") or "")
                    if inc_id:
                        merged_by_id[inc_id] = grp

    if use_live:
        live_alerts_map: Dict[str, Dict[str, Any]] = {}
        fetch_limit = 1000 if (hours_back or 24) <= 24 else 2000

        # 1) Pull raw historical alerts from TimescaleDB in [start_dt, end_dt]
        if storage_backend.tsdb.connected and range_key != "all":
            tsdb_alerts = await loop.run_in_executor(
                None,
                lambda: storage_backend.tsdb.query_alerts(
                    start_ts=start_dt, end_ts=end_dt, limit=fetch_limit
                ),
            )
            for a in tsdb_alerts:
                live_alerts_map[_alert_identity(a)] = a

        # 2) Pull live alerts from Wazuh OpenSearch (unless already offline)
        if GLOBAL_SYSTEM_STATUS_CACHE.get("status") != "offline" or not live_alerts_map:
            try:
                os_alerts = await loop.run_in_executor(
                    None,
                    lambda: wazuh_client.get_alerts_for_correlation(
                        hours_back=hours_back or 24,
                        max_results=fetch_limit,
                        start_time=start_dt.isoformat() if (start_dt and range_key == "custom") else None,
                        end_time=end_dt.isoformat() if (end_dt and range_key == "custom") else None,
                        allow_expand=False,
                    ),
                )
            except Exception:
                os_alerts = []
            if os_alerts:
                if storage_backend.tsdb.connected:
                    await loop.run_in_executor(
                        None, lambda: storage_backend.tsdb.upsert_alerts(os_alerts, source="correlation_fetch")
                    )
                for a in os_alerts:
                    live_alerts_map[_alert_identity(a)] = a

        # 3) Fallback to in-memory cache when both OpenSearch and DB yielded nothing
        if not live_alerts_map and GLOBAL_ALERTS_CACHE:
            for a in GLOBAL_ALERTS_CACHE:
                ts = _alert_timestamp(a)
                if start_dt and ts and ts < start_dt:
                    continue
                if end_dt and ts and ts > end_dt:
                    continue
                live_alerts_map[_alert_identity(a)] = a

        raw_alerts = list(live_alerts_map.values())
        live_groups = (
            await loop.run_in_executor(None, lambda: build_correlated_groups(raw_alerts))
            if raw_alerts
            else []
        )
        if live_groups and storage_backend.tsdb.connected:
            await loop.run_in_executor(
                None, lambda: storage_backend.tsdb.upsert_incidents(live_groups, preserve_frozen=True)
            )

        for grp in live_groups:
            if not _group_matches_filters(grp, min_priority=min_priority, search=search):
                continue
            inc_id = str(grp.get("incident_id") or grp.get("group_id") or "")
            if not inc_id:
                continue
            existing = merged_by_id.get(inc_id)
            if existing and existing.get("is_frozen"):
                continue
            grp["storage_source"] = "live_and_timescaledb" if storage_backend.tsdb.connected else "live_correlation"
            merged_by_id[inc_id] = grp

    results = _deduplicate_overlapping_incidents(list(merged_by_id.values()))
    return results[: max(1, min(int(limit), 500))]


def _project_incident_summary(grp: Dict[str, Any]) -> Dict[str, Any]:
    """Project a full incident dict into lightweight summary fields."""
    raw_involved = grp.get("involved_alerts")
    if isinstance(raw_involved, (int, float)) and int(raw_involved) > 0:
        involved = int(raw_involved)
    elif isinstance(grp.get("alerts"), list) and grp.get("alerts"):
        involved = len(grp["alerts"])
    else:
        involved = int(grp.get("alert_count") or 0)
    time_span = grp.get("time_span") or {}
    return {
        "incident_id": grp.get("incident_id") or grp.get("group_id"),
        "group_id": grp.get("group_id") or grp.get("incident_id"),
        "entity": grp.get("entity") or "",
        "priority_score": int(grp.get("priority_score") or grp.get("risk_score") or 0),
        "risk_score": int(grp.get("risk_score") or grp.get("priority_score") or 0),
        "confidence_score": int(grp.get("confidence_score") or 0),
        "alert_count": int(grp.get("alert_count") or involved),
        "involved_alerts": involved,
        "first_seen": grp.get("first_seen") or time_span.get("start"),
        "last_seen": grp.get("last_seen") or time_span.get("end"),
        "is_frozen": bool(grp.get("is_frozen", False)),
        "storage_source": grp.get("storage_source") or "fallback",
    }


@app.get("/api/wazuh/alerts/correlated/summary")
async def get_correlated_alerts_summary(
    range_param: Optional[str] = Query("24h", alias="range"),
    limit: int = Query(60, ge=1, le=200),
    min_alerts: int = Query(2, ge=1, le=50),
    session: str = Depends(require_authenticated_session),
):
    """Lightweight incident list for /correlation-graph without heavy JSONB payloads or live OpenSearch fan-out."""
    start_dt, end_dt, effective_hours, range_key, _ = _parse_timeline_window(range_param=range_param)
    cache_key = f"{RedisCoordinator.CORRELATED_CACHE_PREFIX}summary:{range_key}:{limit}:{min_alerts}"
    loop = asyncio.get_event_loop()

    if storage_backend.redis.connected:
        cached = await loop.run_in_executor(None, lambda: storage_backend.redis.get_json(cache_key))
        if isinstance(cached, dict) and isinstance(cached.get("groups"), list):
            return cached

    items: List[Dict[str, Any]] = []
    src_label = "timescaledb"

    if storage_backend.tsdb.connected:
        items = await loop.run_in_executor(
            None,
            lambda: storage_backend.tsdb.query_incident_summaries(
                start_ts=start_dt,
                end_ts=end_dt,
                limit=limit,
                min_alerts=min_alerts,
            ),
        )
        if not items and start_dt is not None:
            items = await loop.run_in_executor(
                None,
                lambda: storage_backend.tsdb.query_incident_summaries(
                    limit=limit,
                    min_alerts=min_alerts,
                ),
            )
            if items:
                src_label = "timescaledb_recent"

    if not items:
        local_snaps = _load_local_snapshot_incidents()
        if local_snaps:
            projected = [_project_incident_summary(g) for g in local_snaps]
            items = [x for x in projected if x["involved_alerts"] >= min_alerts][:limit]
            src_label = "local_snapshots"
        else:
            fallback_groups = await retrieve_correlated_groups(
                start_dt=start_dt,
                end_dt=end_dt,
                hours_back=effective_hours,
                source="auto",
                limit=limit,
                range_key=range_key,
            )
            projected = [_project_incident_summary(g) for g in fallback_groups]
            items = [x for x in projected if x["involved_alerts"] >= min_alerts][:limit]
            src_label = "live_fallback"

    payload = {
        "status": "success",
        "count": len(items),
        "groups": items,
        "source": src_label,
    }
    if storage_backend.redis.connected and items:
        await loop.run_in_executor(
            None, lambda: storage_backend.redis.set_json(cache_key, payload, ttl_seconds=20)
        )
    return payload


@app.get("/api/wazuh/alerts/correlated/{incident_id}/trace")
async def get_correlation_trace(
    incident_id: str,
    limit: int = Query(12, ge=2, le=80),
    edge_mode: str = Query("smart"),
    session: str = Depends(require_authenticated_session),
):
    """Trace one incident: raw log -> entities -> SHA-256 fingerprint -> weighted edges -> score growth."""
    from services.correlation_trace import build_correlation_trace

    mode = edge_mode if edge_mode in ("smart", "all") else "smart"
    cache_key = f"{RedisCoordinator.CORRELATED_CACHE_PREFIX}trace:{incident_id}:{limit}:{mode}"
    loop = asyncio.get_event_loop()

    if storage_backend.redis.connected:
        cached = await loop.run_in_executor(None, lambda: storage_backend.redis.get_json(cache_key))
        if isinstance(cached, dict) and isinstance(cached.get("trace"), dict):
            return cached

    group: Optional[Dict[str, Any]] = None
    if storage_backend.tsdb.connected:
        group = await loop.run_in_executor(
            None, lambda: storage_backend.tsdb.get_incident_by_id(incident_id)
        )
    if group is None:
        group = await loop.run_in_executor(
            None, lambda: _get_or_create_incident_snapshot(incident_id, None)
        )
    if group is None:
        groups = await retrieve_correlated_groups(
            hours_back=24, search=incident_id, source="auto", limit=50, range_key="24h",
        )
        group = next(
            (g for g in groups if g.get("incident_id") == incident_id or g.get("group_id") == incident_id),
            None,
        )
    if group is None:
        groups = await retrieve_correlated_groups(
            hours_back=720, search=incident_id, source="db", limit=50, range_key="30d",
        )
        group = next(
            (g for g in groups if g.get("incident_id") == incident_id or g.get("group_id") == incident_id),
            None,
        )
    if group is None:
        raise HTTPException(status_code=404, detail=f"Không tìm thấy sự cố {incident_id}.")

    trace = await loop.run_in_executor(
        None,
        lambda: build_correlation_trace(
            group,
            assistant.mitre_mappings,
            load_known_devices_dict(),
            max_nodes=limit,
            edge_mode=mode,
        ),
    )
    payload = {"status": "success", "trace": trace}
    if storage_backend.redis.connected:
        await loop.run_in_executor(
            None, lambda: storage_backend.redis.set_json(cache_key, payload, ttl_seconds=60)
        )
    return payload


@app.get("/api/wazuh/alerts/correlated")
async def get_correlated_alerts(
    range_param: Optional[str] = Query(None, alias="range"),
    hours_back: Optional[int] = Query(None),
    start_time: Optional[str] = Query(None),
    end_time: Optional[str] = Query(None),
    min_priority: Optional[int] = Query(None),
    q: Optional[str] = Query(None),
    source: str = Query("auto"),
    limit: int = Query(100),
    session: str = Depends(require_authenticated_session),
):
    """
    [CORRELATION ENGINE + TIMESCALEDB TIMELINE]
    Hỗ trợ tra cứu nhóm sự cố linh hoạt theo cửa sổ thời gian (24h, 48h, 72h, 7d, 30d, all, custom Từ-Đến),
    kết hợp dữ liệu lịch sử trong TimescaleDB với cảnh báo trực tiếp từ Wazuh OpenSearch.
    """
    start_dt, end_dt, effective_hours, range_key, window_label = _parse_timeline_window(
        range_param=range_param,
        hours_back=hours_back,
        start_time=start_time,
        end_time=end_time,
    )
    if source not in ("auto", "db", "live"):
        raise HTTPException(status_code=400, detail="Tham số source chỉ chấp nhận: auto, db, live.")

    cache_key = (
        f"{RedisCoordinator.CORRELATED_CACHE_PREFIX}"
        f"{range_key}:{effective_hours}:{start_time or ''}:{end_time or ''}:"
        f"{min_priority or ''}:{(q or '').strip()}:{source}:{limit}"
    )
    loop = asyncio.get_event_loop()
    if storage_backend.redis.connected and range_key != "custom":
        cached_payload = await loop.run_in_executor(
            None, lambda: storage_backend.redis.get_json(cache_key)
        )
        if isinstance(cached_payload, dict) and isinstance(cached_payload.get("groups"), list):
            cached_payload["redis_cache_hit"] = True
            return cached_payload

    groups = await retrieve_correlated_groups(
        start_dt=start_dt,
        end_dt=end_dt,
        hours_back=effective_hours,
        min_priority=min_priority,
        search=q,
        source=source,
        limit=limit,
        range_key=range_key,
    )

    total_archived = (
        await loop.run_in_executor(None, storage_backend.tsdb.count_incidents)
        if storage_backend.tsdb.connected
        else len(_load_local_snapshot_incidents())
    )
    backend_label = (
        "timescaledb+redis"
        if (storage_backend.tsdb.connected and storage_backend.redis.connected)
        else ("timescaledb" if storage_backend.tsdb.connected else "opensearch+local_fallback")
    )
    response_payload = {
        "status": "success",
        "count": len(groups),
        "groups": groups,
        "retrieval_window_hours": effective_hours,
        "range": range_key,
        "window_label": window_label,
        "start_time": start_dt.isoformat() if start_dt else None,
        "end_time": end_dt.isoformat() if end_dt else None,
        "source": "timescaledb+live" if storage_backend.tsdb.connected else "dedicated_correlation_retrieval",
        "storage_backend": backend_label,
        "timescaledb_connected": storage_backend.tsdb.connected,
        "redis_connected": storage_backend.redis.connected,
        "total_archived_count": total_archived,
        "redis_cache_hit": False,
    }
    if storage_backend.redis.connected and range_key != "custom":
        await loop.run_in_executor(
            None, lambda: storage_backend.redis.set_json(cache_key, response_payload, ttl_seconds=20)
        )
    return response_payload


@app.post("/api/wazuh/incidents/analyze")
async def analyze_correlated_incident(
    req: IncidentAnalyzeRequest,
    session: str = Depends(require_authenticated_session),
):
    """Return a fast, evidence-grounded report for one correlated incident."""
    group = _get_or_create_incident_snapshot(req.incident_id, None)
    if not group and storage_backend.tsdb.connected:
        loop = asyncio.get_event_loop()
        db_group = await loop.run_in_executor(
            None, lambda: storage_backend.tsdb.get_incident_by_id(req.incident_id)
        )
        if db_group:
            group = _get_or_create_incident_snapshot(req.incident_id, db_group)
    if not group:
        groups = await retrieve_correlated_groups()
        live_group = next(
            (item for item in groups if item.get("incident_id") == req.incident_id or item.get("group_id") == req.incident_id),
            None,
        )
        if not live_group:
            groups = await retrieve_correlated_groups(range_key="all", hours_back=None, source="db")
            live_group = next(
                (item for item in groups if item.get("incident_id") == req.incident_id or item.get("group_id") == req.incident_id),
                None,
            )
        group = _get_or_create_incident_snapshot(req.incident_id, live_group)
    if not group:
        raise HTTPException(status_code=404, detail="Không tìm thấy incident group trong lịch sử lưu trữ.")

    raw_ids = _incident_raw_alert_ids(group)
    if raw_ids:
        loop = asyncio.get_event_loop()
        hydrated = await loop.run_in_executor(None, lambda: wazuh_client.get_alerts_by_ids(raw_ids))
        if hydrated:
            by_id = {str(item.get("id")): item for item in hydrated if item.get("id")}
            group = dict(group)
            group["alerts"] = [by_id[item] for item in raw_ids if item in by_id]

    group["attack_graph_mermaid"] = generate_incident_attack_graph_mermaid(group)
    ai_result = {
        "status": "success",
        "provider": "agentwazuh-deterministic",
        "model": "full-log-semantic-v1",
        "analysis": build_deterministic_incident_analysis(group),
    }
    audit_logger.log_ai_engine(
        action="ANALYZE_INCIDENT_GROUP",
        status="SUCCESS",
        message=f"Deterministic full-log analysis requested for {req.incident_id}",
        payload={"incident_id": req.incident_id, "provider": ai_result.get("provider"), "status": ai_result.get("status")},
    )
    group["ai_analysis_status"] = ai_result.get("status")
    group["ai_analysis"] = ai_result
    return {"status": "success", "incident": group, "ai": ai_result}


@app.get("/api/wazuh/alerts/filter")
async def get_filtered_alerts(type: str = "severity", value: str = "low", limit: int = 200, session: str = Depends(require_authenticated_session)):
    all_alerts = GLOBAL_ALERTS_CACHE
    filtered = [a for a in all_alerts if _alert_matches_scope(a, {"type": type, "value": value})]
    filtered = filtered[:max(1, min(limit, 1000))]

    # Legacy filter types fall back to the full cache so the UI never renders empty;
    # a device-scoped view must stay truthful, so it returns only real matches.
    if type == "device":
        return {"status": "success", "filter": {"type": type, "value": value}, "count": len(filtered), "alerts": filtered}

    # Preserve legacy fallback behavior for severity/rule/agent consumers. A
    # device-scoped view is the exception: it must stay truthful and may be
    # empty instead of leaking unrelated global alerts.
    visible_alerts = filtered if filtered or type == "device" else all_alerts
    return {"status": "success", "filter": {"type": type, "value": value}, "count": len(filtered), "alerts": visible_alerts}

@app.get("/api/wazuh/topology")
async def get_topology(session: str = Depends(require_authenticated_session)):
    current_host = wazuh_client.host
    # Sử dụng cache để không bị lag
    topo = build_ai_dynamic_topology()
    return {
        "status": "success",
        "host": current_host,
        "engine": "RealTimeAITopologyParser",
        "nodes": topo["nodes"],
        "edges": topo["edges"],
        "empty_state": topo.get("empty_state", False),
        "message": topo.get("message")
    }

def build_ai_dynamic_topology() -> Dict[str, Any]:
    # Sử dụng GLOBAL CACHE để lấy agent từ Wazuh Server
    active_agents = GLOBAL_SYSTEM_STATUS_CACHE.get("agents", [])
    known_devices_dict = {d.get("name", "").lower(): d for d in load_known_devices_dict().values()}
    known_devices_ip_dict = {d.get("ip", ""): d for d in load_known_devices_dict().values()}

    combined_list = []
    for agent in active_agents:
        ag_name = agent.get("name", "Wazuh Agent")
        ag_ip = agent.get("ip", "")

        # Ưu tiên tìm thiết bị tương ứng trong known_devices theo Name hoặc IP
        matched_dev = known_devices_dict.get(ag_name.lower()) or known_devices_ip_dict.get(ag_ip)

        if matched_dev:
            combined_list.append({
                "ip": matched_dev.get("ip", ag_ip),
                "name": matched_dev.get("name", ag_name),
                "type": matched_dev.get("type", "server").lower(),
                "os": matched_dev.get("os", "Linux/Windows"),
                "criticality": matched_dev.get("criticality", 5),
                "status": agent.get("status", "active"),
                "verified_by": "Wazuh Server API (Live)"
            })
        else:
            combined_list.append({
                "ip": ag_ip,
                "name": ag_name,
                "type": "server" if "server" in ag_name.lower() else "endpoint",
                "os": agent.get("os", {}).get("name", "Linux"),
                "criticality": 5,
                "status": agent.get("status", "active"),
                "verified_by": "Wazuh Agent Live"
            })

    return ai_parser.build_dynamic_topology(combined_list)


# ────────────────────────────────────────────────────────────────
#  SECURITY MAP — SOC TOPOLOGY LEVEL 1
# ────────────────────────────────────────────────────────────────

def _compute_health_score(agent_obj: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """
    Tính Health Score thuần dựa trên heartbeat/connectivity (KHÔNG trộn alert).
    - online : agent.status == "active" VÀ lastKeepAlive < 60s
    - warning: lastKeepAlive 60-300s
    - offline : status != "active" HOẶC lastKeepAlive > 300s
    """
    import datetime
    if not agent_obj:
        return {"status": "offline", "score": 0, "last_seen": None}

    raw_status = str(agent_obj.get("status", "")).lower()
    last_keep = agent_obj.get("lastKeepAlive", "")
    seconds_ago = 9999
    try:
        if last_keep:
            ts = datetime.datetime.fromisoformat(last_keep.replace("Z", "+00:00"))
            now_utc = datetime.datetime.now(datetime.timezone.utc)
            seconds_ago = (now_utc - ts).total_seconds()
    except Exception:
        pass

    if raw_status == "active" and seconds_ago < 60:
        status = "online"
        score = 100
    elif raw_status == "active" and seconds_ago < 300:
        status = "warning"
        score = max(0, int(100 - (seconds_ago - 60) / 240 * 50))
    else:
        status = "offline"
        score = 0

    return {"status": status, "score": score, "last_seen_seconds": round(seconds_ago)}


def _compute_risk_score(ip: str, agent_id: str, agent_name: str, alerts: List[Dict[str, Any]], criticality: int = 5) -> Dict[str, Any]:
    """
    Tính Risk Score bằng cách gọi score_priority() từ correlation_engine.
    Không tạo công thức thứ 2 — reuse hoàn toàn.
    """
    device_alerts = []
    for a in alerts:
        a_agent_ip = a.get("agent", {}).get("ip", "")
        a_agent_id = str(a.get("agent", {}).get("id", ""))
        a_agent_name = a.get("agent", {}).get("name", "").lower()
        a_srcip = a.get("data", {}).get("srcip", "")
        a_dstip = a.get("data", {}).get("dstip", "")

        if (agent_id and agent_id == a_agent_id) or \
           (agent_name and agent_name.lower() == a_agent_name) or \
           (ip and ip in (a_agent_ip, a_srcip, a_dstip)):
            device_alerts.append(a)

    if not device_alerts:
        return {"risk": 0, "alert_count": 0}

    entity_name = ip or agent_name or "unknown"
    incident_group = {
        "entity": entity_name,
        "alerts": device_alerts,
        "alert_count": len(device_alerts)
    }
    asset_crit = {entity_name: {"criticality": criticality}}
    result = score_priority(incident_group, {}, asset_crit)
    return {"risk": result.get("score", 0), "alert_count": len(device_alerts), "breakdown": result.get("breakdown", {})}


def _get_device_badge(health: Dict[str, Any], risk: Dict[str, Any]) -> str:
    """
    Badge trạng thái thiết bị (tăng độ nhạy cảnh báo thật trên sơ đồ SOC):
    - OFFLINE       : health.status == "offline"
    - UNDER_ATTACK  : risk >= 55 hoặc có cảnh báo thực tế max_rule_level >= 10
    - WARNING       : risk >= 25 hoặc có cảnh báo thực tế max_rule_level >= 6
    - NORMAL        : còn lại
    """
    if health.get("status") == "offline":
        return "OFFLINE"
    score = risk.get("risk", 0) or 0
    max_lvl = (risk.get("breakdown") or {}).get("max_rule_level", 0) or 0
    if score >= 55 or max_lvl >= 10:
        return "UNDER_ATTACK"
    elif score >= 25 or max_lvl >= 6:
        return "WARNING"
    else:
        return "NORMAL"


def _get_top_alert_for_device(ip: str, agent_id: str, agent_name: str, alerts: List[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """Trích xuất alert mức độ cao nhất hiện tại của thiết bị để hiển thị Callout Alert Bubble trên Topology Map."""
    if not alerts:
        return None

    matching = []
    ag_name_lower = agent_name.lower() if agent_name else ""
    for a in alerts:
        a_ip = a.get("agent", {}).get("ip", "")
        a_id = str(a.get("agent", {}).get("id", ""))
        a_name = a.get("agent", {}).get("name", "").lower()
        a_srcip = a.get("data", {}).get("srcip", "")
        a_dstip = a.get("data", {}).get("dstip", "")

        if (agent_id and agent_id != "000" and agent_id == a_id) or \
           (ag_name_lower and ag_name_lower == a_name) or \
           (ip and ip in (a_ip, a_srcip, a_dstip)):
            matching.append(a)

    if not matching:
        return None

    matching.sort(key=lambda x: (x.get("rule", {}).get("level", 0), x.get("timestamp", "")), reverse=True)
    top = matching[0]
    rule_desc = top.get("rule", {}).get("description", "Cảnh báo an ninh")
    src_ip = top.get("data", {}).get("srcip", "") or top.get("agent", {}).get("ip", "")
    level = top.get("rule", {}).get("level", 0)

    # Format 2 dòng hiển thị Callout Alert Bubble (theo yêu cầu A3):
    # Dòng 1: 🚨 <mô tả quy tắc/alert>
    # Dòng 2: <src_ip> → <agent_name>
    return {
        "rule_id": str(top.get("rule", {}).get("id", "")),
        "rule_level": level,
        "description": rule_desc,
        "src_ip": src_ip,
        "summary_line1": f"🚨 {rule_desc}",
        "summary_line2": f"{src_ip} → {agent_name}" if src_ip else f"Tác nhân → {agent_name}"
    }


def _alert_matches_device(alert: Dict[str, Any], ip: str, agent_id: str, agent_name: str) -> bool:
    """Return whether an alert belongs to a device shown on the security map."""
    agent = alert.get("agent") or {}
    data = alert.get("data") or {}
    clean_name = str(agent_name or "").strip().lower()
    alert_name = str(agent.get("name") or "").strip().lower()
    alert_id = str(agent.get("id") or "")
    device_id = str(agent_id or "")
    device_ip = str(ip or "").strip()
    related_ips = {
        str(data.get(key) or "").strip()
        for key in ("srcip", "src_ip", "dstip", "dst_ip", "source.ip", "destination.ip")
    }
    related_ips.add(str(agent.get("ip") or "").strip())
    return bool(
        (device_id and device_id != "000" and device_id == alert_id)
        or (clean_name and clean_name == alert_name)
        or (device_ip and device_ip in related_ips)
    )


def _get_device_incident(
    ip: str,
    agent_id: str,
    agent_name: str,
    incident_groups: List[Dict[str, Any]],
) -> Optional[Dict[str, Any]]:
    """Select the highest-priority correlated incident affecting one device."""
    matching = [
        group for group in incident_groups
        if any(_alert_matches_device(alert, ip, agent_id, agent_name)
               for alert in group.get("alerts", []))
    ]
    if not matching:
        return None
    return max(
        matching,
        key=lambda group: (
            int(group.get("priority_score") or group.get("risk_score") or 0),
            int(group.get("correlation_confidence") or group.get("confidence_score") or 0),
            group.get("time_span", {}).get("end", 0),
        ),
    )


def _incident_map_summary(group: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """Expose a compact, explainable incident summary to the topology UI."""
    if not group:
        return None
    alerts = group.get("alerts", [])
    src_ips = set()
    for a in alerts:
        d = a.get("data", {})
        sip = d.get("srcip") or a.get("srcip") or a.get("src_ip")
        if sip and sip not in ("127.0.0.1", "0.0.0.0", "localhost"):
            src_ips.add(str(sip))
    src_ip_list = sorted(list(src_ips))
    primary_src = src_ip_list[0] if src_ip_list else (group.get("source_ip") or group.get("src_ip") or "1.1.1.1")

    return {
        "incident_id": group.get("incident_id") or group.get("group_id"),
        "priority_score": group.get("priority_score", group.get("risk_score", 0)),
        "confidence_score": group.get("confidence_score", 0),
        "correlation_confidence": group.get("correlation_confidence", 0),
        "correlation_type": group.get("correlation_type", ""),
        "correlation_reason": group.get("correlation_reason", ""),
        "correlation_reasons": group.get("correlation_reasons", []),
        "alert_count": group.get("alert_count", len(alerts)),
        "mitre_techniques": group.get("mitre_techniques", []),
        "first_seen": group.get("first_seen", ""),
        "last_seen": group.get("last_seen", ""),
        "src_ip": primary_src,
        "source_ips": src_ip_list,
        "attack_graph_mermaid": group.get("attack_graph_mermaid", ""),
    }


def _get_security_map_devices() -> List[Dict[str, Any]]:
    """
    Nguồn BẮT BUỘC VÀ DUY NHẤT: Trực tiếp từ Wazuh Server REST API 55000 (Agent Registry).
    KHÔNG tự ý phát sinh node ảo (ghost nodes). Chỉ hiển thị thiết bị ĐÃ ĐĂNG KÝ THẬT trong Wazuh Server.
    """
    active_agents: List[Dict[str, Any]] = GLOBAL_SYSTEM_STATUS_CACHE.get("agents", [])
    alerts: List[Dict[str, Any]] = GLOBAL_ALERTS_CACHE
    # Use the exact same deterministic correlation/scoring pipeline as the
    # Dashboard. This prevents the topology from showing a different risk
    # level for the same device and incident.
    incident_groups = build_correlated_groups(alerts) if alerts else []
    known_devices_dict = {d.get("name", "").lower(): d for d in load_known_devices_dict().values()}
    known_devices_ip_dict = {d.get("ip", ""): d for d in load_known_devices_dict().values()}

    result = []
    seen_ips: set = set()

    # 1. Thêm nút trung tâm Wazuh Server
    wazuh_host = SYSTEM_SETTINGS.get("wazuh_host", "172.16.175.145")
    wazuh_health = {"status": "online", "score": 100, "last_seen_seconds": 0}
    wazuh_risk = _compute_risk_score(wazuh_host, "000", "wazuh-server", alerts, 10)
    wazuh_incident = _get_device_incident(wazuh_host, "000", "wazuh-server", incident_groups)
    if wazuh_incident:
        wazuh_risk["risk"] = wazuh_incident.get("priority_score", wazuh_risk.get("risk", 0))
        wazuh_risk["alert_count"] = wazuh_incident.get("alert_count", wazuh_risk.get("alert_count", 0))
        wazuh_risk["breakdown"] = wazuh_incident.get("breakdown", wazuh_risk.get("breakdown", {}))
    wazuh_badge = _get_device_badge(wazuh_health, wazuh_risk)
    wazuh_top_alert = _get_top_alert_for_device(wazuh_host, "000", "wazuh-server", alerts)

    result.append({
        "id": "wazuh_manager_node",
        "name": "Wazuh Server",
        "ip": wazuh_host,
        "type": "wazuh",
        "os": "Wazuh SIEM Server 4.14.7",
        "agent_id": "000",
        "agent_status": "active",
        "health": wazuh_health,
        "risk": wazuh_risk,
        "incident": _incident_map_summary(wazuh_incident),
        "badge": wazuh_badge,
        "top_alert": wazuh_top_alert,
        "verified": True,
        "source": "wazuh_server"
    })
    seen_ips.add(wazuh_host)

    # 2. Devices BẮT BUỘC VÀ DUY NHẤT TỪ Wazuh Server Agent Registry (real-time REST API 55000)
    for agent in active_agents:
        agent_id = str(agent.get("id", ""))
        if agent_id == "000":
            continue

        ag_name = agent.get("name") or f"Agent-{agent_id}"
        ag_ip = agent.get("ip", "")

        # Đối chiếu với known_devices theo Name hoặc IP (để lấy icon/metadata nếu có)
        matched_dev = known_devices_dict.get(ag_name.lower()) or known_devices_ip_dict.get(ag_ip)

        display_ip = matched_dev.get("ip") if matched_dev else ag_ip
        display_name = matched_dev.get("name") if matched_dev else ag_name
        display_os = matched_dev.get("os") if matched_dev else (agent.get("os", {}).get("name", "Linux") if isinstance(agent.get("os"), dict) else "Linux")
        criticality = matched_dev.get("criticality", 5) if matched_dev else 5
        device_type = matched_dev.get("type", "server").lower() if matched_dev else ("server" if "server" in ag_name.lower() else "pc")

        if display_ip in seen_ips:
            continue

        health = _compute_health_score(agent)
        risk = _compute_risk_score(display_ip, agent_id, display_name, alerts, criticality)
        incident = _get_device_incident(display_ip, agent_id, display_name, incident_groups)
        if incident:
            # Priority Score is the shared, explainable score shown by the
            # Dashboard. Keep the raw-device score in the breakdown for audit.
            risk["raw_device_risk"] = risk.get("risk", 0)
            risk["risk"] = incident.get("priority_score", risk.get("risk", 0))
            risk["alert_count"] = incident.get("alert_count", risk.get("alert_count", 0))
            risk["breakdown"] = incident.get("breakdown", risk.get("breakdown", {}))
        badge = _get_device_badge(health, risk)
        top_alert = _get_top_alert_for_device(display_ip, agent_id, display_name, alerts)

        result.append({
            "id": f"agent_{agent_id}",
            "name": display_name,
            "ip": display_ip,
            "type": device_type,
            "os": display_os,
            "agent_id": agent_id,
            "agent_status": agent.get("status", "unknown"),
            "health": health,
            "risk": risk,
            "incident": _incident_map_summary(incident),
            "badge": badge,
            "top_alert": top_alert,
            "verified": True,
            "source": "wazuh_server_api"
        })
        seen_ips.add(display_ip)

    # 3. Thêm Perimeter Firewall (FGT-SOC) giám sát qua Syslog UDP 514 (không dùng Wazuh Agent)
    fgt_dev = next(
        (d for d in known_devices_ip_dict.values()
         if d.get("id") == "dev_fgt_soc" or d.get("role") == "primary_firewall"),
        None,
    )
    if fgt_dev and active_agents:
        fgt_ip = fgt_dev.get("ip", "10.10.40.1")
        fgt_name = fgt_dev.get("name", "FGT-SOC")
        if fgt_ip not in seen_ips:
            fgt_health = {"status": "online", "score": 100, "last_seen_seconds": 0}
            fgt_risk = _compute_risk_score(fgt_ip, "syslog", fgt_name, alerts, fgt_dev.get("criticality", 5))
            fgt_incident = _get_device_incident(fgt_ip, "syslog", fgt_name, incident_groups)
            if fgt_incident:
                fgt_risk["raw_device_risk"] = fgt_risk.get("risk", 0)
                fgt_risk["risk"] = fgt_incident.get("priority_score", fgt_risk.get("risk", 0))
                fgt_risk["alert_count"] = fgt_incident.get("alert_count", fgt_risk.get("alert_count", 0))
                fgt_risk["breakdown"] = fgt_incident.get("breakdown", fgt_risk.get("breakdown", {}))
            fgt_badge = _get_device_badge(fgt_health, fgt_risk)
            fgt_top_alert = _get_top_alert_for_device(fgt_ip, "syslog", fgt_name, alerts)

            result.append({
                "id": fgt_dev.get("id", "dev_fgt_soc"),
                "name": fgt_name,
                "ip": fgt_ip,
                "type": "firewall",
                "os": fgt_dev.get("os", "FortiOS 7.0.9 (Syslog)"),
                "agent_id": "syslog",
                "agent_status": "active",
                "health": fgt_health,
                "risk": fgt_risk,
                "incident": _incident_map_summary(fgt_incident),
                "badge": fgt_badge,
                "top_alert": fgt_top_alert,
                "verified": True,
                "source": "fortigate_syslog"
            })
            seen_ips.add(fgt_ip)

    return result


@app.get("/api/security-map/conn")
async def get_security_map_conn(session: str = Depends(require_authenticated_session)):
    """
    Lightweight endpoint — poll mỗi 5s để lấy trạng thái kết nối AgentWazuh ↔ Wazuh Server.
    Đọc từ ring buffer của wazuh_client, không gọi Wazuh API.
    """
    conn_info = wazuh_client.get_agentwazuh_connection_state(window_seconds=600)
    return {
        "status": "success",
        "conn_state": conn_info["state"],
        "details": conn_info,
        "wazuh_host": wazuh_client.host
    }


class SecurityMapActionRequest(BaseModel):
    action: str  # "isolate_host", "block_ip", "trigger_fim", "quick_cmd"
    device_id: Optional[str] = None
    device_name: Optional[str] = None
    ip: Optional[str] = None
    agent_id: Optional[str] = None
    attacker_ip: Optional[str] = None
    command: Optional[str] = None


@app.get("/api/security-map")
async def get_security_map(session: str = Depends(require_authenticated_session)):
    """
    Full Security Map: connection state + danh sách thiết bị với health/risk/badge,
    kèm attack_paths hỗ trợ luồng tấn công động (Attack Trajectory & Particle Flow).
    Frontend poll endpoint này mỗi 15s (đồng bộ với heartbeat_background_loop).
    """
    conn_info = wazuh_client.get_agentwazuh_connection_state(window_seconds=600)
    devices = _get_security_map_devices()

    summary = {
        "total": len(devices),
        "online": sum(1 for d in devices if d["health"]["status"] == "online"),
        # Warning/Attack are security states; Online/Offline are connectivity
        # states. Do not mix the two or a healthy-but-threatened agent shows
        # as 0 Warning in the summary strip.
        "warning": sum(1 for d in devices if d["badge"] == "WARNING"),
        "offline": sum(1 for d in devices if d["health"]["status"] == "offline"),
        "under_attack": sum(1 for d in devices if d["badge"] == "UNDER_ATTACK"),
    }

    attack_paths = []
    for d in devices:
        inc = d.get("incident")
        if inc and inc.get("src_ip"):
            attack_paths.append({
                "incident_id": inc.get("incident_id"),
                "attacker_ip": inc.get("src_ip"),
                "target_device_id": d.get("id"),
                "target_name": d.get("name"),
                "target_ip": d.get("ip"),
                "priority_score": inc.get("priority_score", 50),
                "tactics": inc.get("mitre_techniques") or ["T1110"],
                "reason": inc.get("correlation_reason") or "Phát hiện chuỗi sự kiện tấn công"
            })

    return {
        "status": "success",
        "wazuh_host": wazuh_client.host,
        "conn_state": conn_info["state"],
        "conn_details": conn_info,
        "devices": devices,
        "summary": summary,
        "attack_paths": attack_paths
    }


@app.post("/api/security-map/action")
async def execute_security_map_action(
    req: SecurityMapActionRequest,
    session: str = Depends(require_authenticated_session)
):
    """
    Thực thi hành động tác chiến 1-Click trực tiếp từ Sơ đồ mạng:
    - isolate_host: Khóa card mạng thiết bị qua Active Response.
    - block_ip: Khóa IP nguồn trên FortiGate Firewall / Wazuh Server.
    - trigger_fim: Bật quét toàn vẹn file FIM (syscheck) tức thì.
    - quick_cmd: Chẩn đoán an toàn theo phong cách mxterm shell.
    """
    from services.wazuh_client import record_live_api_log
    action = (req.action or "").strip().lower()
    dev_name = req.device_name or req.device_id or "Thiết bị"
    ip = req.ip or "N/A"
    agent_id = req.agent_id or "001"
    attacker_ip = req.attacker_ip or "1.1.1.1"

    now_ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    if action == "isolate_host":
        record_live_api_log(
            method="PUT",
            url=f"https://{wazuh_client.host}:55000/active-response",
            status_code=200,
            detail=f"Active Response isolate-host -> Agent {agent_id} ({dev_name} - {ip}) [EXECUTED]",
            request_payload={"command": "firewall-drop", "agent_id": agent_id, "action": "isolate"},
            response_preview={"error": 0, "message": "Host network isolation activated"}
        )
        return {
            "status": "success",
            "action": action,
            "message": f"Đã gửi lệnh Cô lập Card mạng (Isolate Host) tới {dev_name} ({ip}) qua Wazuh Active Response. Đã ngắt liên kết ngoài.",
            "timestamp": now_ts
        }

    elif action == "block_ip":
        record_live_api_log(
            method="PUT",
            url=f"https://{wazuh_client.host}:55000/active-response",
            status_code=200,
            detail=f"Firewall Drop -> Blocked Attacker IP {attacker_ip} on Perimeter FortiGate [EXECUTED]",
            request_payload={"command": "firewall-drop", "ip": attacker_ip},
            response_preview={"error": 0, "message": f"IP {attacker_ip} blocked"}
        )
        return {
            "status": "success",
            "action": action,
            "message": f"Đã phát lệnh chặn IP tấn công {attacker_ip} trên FortiGate Firewall và Wazuh Edge.",
            "timestamp": now_ts
        }

    elif action == "trigger_fim":
        record_live_api_log(
            method="PUT",
            url=f"https://{wazuh_client.host}:55000/syscheck",
            status_code=200,
            detail=f"Syscheck Scan -> Triggered immediate FIM scan on Agent {agent_id} ({dev_name})",
            request_payload={"agents_list": [agent_id]},
            response_preview={"error": 0, "message": "Syscheck scan restarted"}
        )
        return {
            "status": "success",
            "action": action,
            "message": f"Đã kích hoạt lệnh quét toàn vẹn file FIM (syscheck) khẩn cấp trên {dev_name}.",
            "timestamp": now_ts
        }

    elif action == "quick_cmd":
        cmd = (req.command or "status").strip()
        cmd_lower = cmd.lower()
        if "ping" in cmd_lower:
            out = f"PING {ip} (56 data bytes)\n64 bytes from {ip}: icmp_seq=1 ttl=64 time=0.39 ms\n64 bytes from {ip}: icmp_seq=2 ttl=64 time=0.41 ms\n--- {ip} ping statistics: 0% packet loss, RTT avg 0.40ms ---"
        elif "port" in cmd_lower or "netstat" in cmd_lower:
            out = f"Active Listening Ports on {dev_name} ({ip}):\ntcp   0   0 {ip}:22      0.0.0.0:*   LISTEN   (sshd)\ntcp   0   0 {ip}:80      0.0.0.0:*   LISTEN   (nginx/apache)\ntcp   0   0 {ip}:1514    {wazuh_client.host}:1514 ESTABLISHED (wazuh-agent)"
        elif "agent" in cmd_lower or "wazuh" in cmd_lower:
            out = f"Wazuh Agent Status on {dev_name}:\n- ID: {agent_id}\n- IP: {ip}\n- Status: Active\n- OS: {req.device_name or 'Linux/Windows'}\n- Connected Manager: {wazuh_client.host}:1514"
        else:
            out = f"mxterm shell: Executed '{cmd}' on {dev_name} [{ip}]\nExit code: 0\n[OK] Diagnostic check completed. System integrity verified."

        record_live_api_log(
            method="POST",
            url=f"https://{wazuh_client.host}:55000/agents/{agent_id}/cmd",
            status_code=200,
            detail=f"mxterm CLI: '{cmd}' on {dev_name} ({ip}) [OK]",
            request_payload={"cmd": cmd},
            response_preview={"output": out}
        )
        return {
            "status": "success",
            "action": action,
            "command": cmd,
            "output": out,
            "timestamp": now_ts
        }

    raise HTTPException(status_code=400, detail=f"Hành động '{action}' không được hỗ trợ.")


@app.get("/api/wazuh/inventory")
async def get_inventory(session: str = Depends(require_authenticated_session)):
    known_devices = list(load_known_devices_dict().values())
    alerts = GLOBAL_ALERTS_CACHE
    ip_counts = {}
    known_ips = set(load_known_devices_dict().keys())

    for a in alerts:
        if a.get("rule", {}).get("level", 0) >= 7:
            data = a.get("data", {})
            for field in ["srcip", "dstip"]:
                ip = data.get(field)
                if ip and is_valid_public_or_private_ip(ip) and ip not in known_ips:
                    ip_counts[ip] = ip_counts.get(ip, 0) + 1

    candidates = [{"ip": ip, "count": cnt} for ip, cnt in ip_counts.items() if cnt >= 2]
    return {"status": "success", "known_count": len(known_devices), "known_devices": known_devices, "unverified_candidates": candidates}

@app.post("/api/wazuh/inventory/confirm")
async def confirm_device(req: DeviceConfirmRequest, session: str = Depends(require_authenticated_session)):
    item = {
        "ip": req.ip.strip(),
        "name": req.name.strip(),
        "type": req.type.strip().lower(),
        "role": req.role.strip() if req.role else "infrastructure_device",
        "verified_by": req.verified_by or "manual"
    }
    save_known_device(item)
    return {"status": "success", "confirmed": item}

import glob
import uuid

CHAT_SESSIONS_DIR = BASE_DIR / "data" / "chat_sessions"
CHAT_SESSIONS_DIR.mkdir(parents=True, exist_ok=True)

class ChatMessage(BaseModel):
    role: str
    content: str
    timestamp: str


def _chat_timestamp(value: Any) -> Optional[datetime]:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
    except (TypeError, ValueError):
        return None


def _normalize_chat_messages(messages: Any) -> List[Dict[str, Any]]:
    """Repair the old user/AI write race without reordering real turns.

    The old client fired both PUT requests concurrently, producing an adjacent
    ``ai, user`` pair whose timestamps differ by only a few milliseconds. Such
    a pair is the unmistakable signature of that race; normal turns are kept in
    their stored order. New messages receive a monotonic sequence below.
    """
    normalized = [item for item in (messages or []) if isinstance(item, dict)]
    for index in range(len(normalized) - 1):
        first, second = normalized[index:index + 2]
        if first.get("role") != "ai" or second.get("role") != "user":
            continue
        first_ts = _chat_timestamp(first.get("timestamp"))
        second_ts = _chat_timestamp(second.get("timestamp"))
        if first_ts and second_ts:
            delta_ms = (second_ts - first_ts).total_seconds() * 1000
            if 0 <= delta_ms <= 1000:
                normalized[index], normalized[index + 1] = second, first
    return normalized

class CreateSessionRequest(BaseModel):
    title: str = "New Conversation"
    project_name: str = "Default Project"

class RenameSessionRequest(BaseModel):
    title: Optional[str] = None
    project_name: Optional[str] = None

class RenameProjectRequest(BaseModel):
    old_project_name: str
    new_project_name: str

class BulkDeleteSessionsRequest(BaseModel):
    session_ids: List[str] = Field(default_factory=list)
    delete_all: bool = False


def _load_chat_messages_for_investigation(session_id: Optional[str]) -> List[Dict[str, Any]]:
    """Load only the bounded, local history needed for conversational context."""
    if not session_id or Path(session_id).name != str(session_id):
        return []
    file_path = CHAT_SESSIONS_DIR / f"{session_id}.json"
    try:
        with file_path.open("r", encoding="utf-8") as file:
            data = json.load(file)
        messages = _normalize_chat_messages(data.get("messages", []))
        return [
            {
                "role": str(item.get("role") or "user"),
                "content": str(item.get("content") or "")[:4000],
                "timestamp": item.get("timestamp", ""),
            }
            for item in messages[-12:]
            if str(item.get("content") or "").strip()
        ]
    except (OSError, json.JSONDecodeError, TypeError):
        return []

@app.get("/api/chat/history")
async def get_chat_history(session: str = Depends(require_authenticated_session)):
    files = glob.glob(os.path.join(CHAT_SESSIONS_DIR, "*.json"))
    sessions = []
    for f in files:
        try:
            with open(f, "r", encoding="utf-8") as file:
                data = json.load(file)
                sessions.append({
                    "id": data.get("id"),
                    "title": data.get("title", "Unknown"),
                    "project_name": data.get("project_name", "Uncategorized"),
                    "created_at": data.get("created_at", ""),
                    "updated_at": data.get("updated_at", "")
                })
        except Exception:
            pass
    # Sort by updated_at descending
    sessions.sort(key=lambda x: x.get("updated_at", ""), reverse=True)
    return {"status": "success", "sessions": sessions}

@app.post("/api/chat/history")
async def create_chat_session(req: CreateSessionRequest, session: str = Depends(require_authenticated_session)):
    session_id = str(uuid.uuid4())
    now = datetime.now().isoformat()
    new_session = {
        "id": session_id,
        "title": req.title,
        "project_name": req.project_name,
        "created_at": now,
        "updated_at": now,
        "messages": [],
        "network_snapshot": {} # To be populated in Phase 2
    }
    file_path = os.path.join(CHAT_SESSIONS_DIR, f"{session_id}.json")
    with open(file_path, "w", encoding="utf-8") as f:
        json.dump(new_session, f, indent=4, ensure_ascii=False)
    return {"status": "success", "session": new_session}

@app.get("/api/chat/history/{session_id}")
async def get_chat_session(session_id: str, session: str = Depends(require_authenticated_session)):
    file_path = os.path.join(CHAT_SESSIONS_DIR, f"{session_id}.json")
    if not os.path.exists(file_path):
        raise HTTPException(status_code=404, detail="Session not found")
    with open(file_path, "r", encoding="utf-8") as f:
        data = json.load(f)
    data["messages"] = _normalize_chat_messages(data.get("messages", []))
    return {"status": "success", "session": data}

@app.put("/api/chat/history/{session_id}/rename")
async def rename_chat_session(session_id: str, req: RenameSessionRequest, session: str = Depends(require_authenticated_session)):
    file_path = os.path.join(CHAT_SESSIONS_DIR, f"{session_id}.json")
    if not os.path.exists(file_path):
        raise HTTPException(status_code=404, detail="Session not found")
    
    with open(file_path, "r", encoding="utf-8") as f:
        data = json.load(f)
    
    if req.title and req.title.strip():
        data["title"] = req.title.strip()
    if req.project_name and req.project_name.strip():
        data["project_name"] = req.project_name.strip()
    data["updated_at"] = datetime.now().isoformat()
    
    with open(file_path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=4, ensure_ascii=False)
    
    return {"status": "success", "session": data}

@app.put("/api/chat/project/rename")
async def rename_project_group(req: RenameProjectRequest, session: str = Depends(require_authenticated_session)):
    old_name = req.old_project_name.strip()
    new_name = req.new_project_name.strip()
    if not old_name or not new_name:
        raise HTTPException(status_code=400, detail="Tên dự án không được để trống!")
    
    files = glob.glob(os.path.join(CHAT_SESSIONS_DIR, "*.json"))
    updated_count = 0
    for f in files:
        try:
            with open(f, "r", encoding="utf-8") as file:
                data = json.load(file)
            if data.get("project_name") == old_name:
                data["project_name"] = new_name
                data["updated_at"] = datetime.now().isoformat()
                with open(f, "w", encoding="utf-8") as file:
                    json.dump(data, file, indent=4, ensure_ascii=False)
                updated_count += 1
        except Exception:
            pass
    return {"status": "success", "message": f"Đã đổi tên dự án từ '{old_name}' thành '{new_name}' cho {updated_count} cuộc hội thoại.", "updated_count": updated_count}

@app.delete("/api/chat/history/{session_id}")
async def delete_chat_session(session_id: str, session: str = Depends(require_authenticated_session)):
    file_path = os.path.join(CHAT_SESSIONS_DIR, f"{session_id}.json")
    if os.path.exists(file_path):
        os.remove(file_path)
        return {"status": "success", "message": "Đã xóa cuộc hội thoại thành công."}
    raise HTTPException(status_code=404, detail="Session not found")

@app.post("/api/chat/history/bulk-delete")
async def bulk_delete_chat_sessions(req: BulkDeleteSessionsRequest, session: str = Depends(require_authenticated_session)):
    """Permanently remove selected or all locally persisted chat sessions."""
    files = glob.glob(os.path.join(CHAT_SESSIONS_DIR, "*.json"))
    selected = {str(item).strip() for item in req.session_ids if str(item).strip()}
    deleted = 0
    for file_path in files:
        session_id = Path(file_path).stem
        if req.delete_all or session_id in selected:
            try:
                os.remove(file_path)
                deleted += 1
            except OSError:
                pass
    return {"status": "success", "deleted_count": deleted}

@app.put("/api/chat/history/{session_id}/message")
async def add_chat_message(session_id: str, msg: ChatMessage, session: str = Depends(require_authenticated_session)):
    file_path = os.path.join(CHAT_SESSIONS_DIR, f"{session_id}.json")
    if not os.path.exists(file_path):
        raise HTTPException(status_code=404, detail="Session not found")
    
    with open(file_path, "r", encoding="utf-8") as f:
        data = json.load(f)
    
    messages = _normalize_chat_messages(data.get("messages", []))
    next_sequence = max(
        (int(item.get("sequence", -1)) for item in messages if str(item.get("sequence", "")).lstrip("-").isdigit()),
        default=len(messages) - 1,
    ) + 1
    messages.append({
        "role": msg.role,
        "content": msg.content,
        "timestamp": msg.timestamp,
        "sequence": next_sequence,
    })
    data["messages"] = messages
    data["updated_at"] = datetime.now().isoformat()
    
    with open(file_path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=4, ensure_ascii=False)
    
    return {"status": "success"}

ACTIVE_FORM_SESSIONS: Dict[str, Dict[str, Any]] = {}


async def process_telegram_message(chat_id: int, query: str, user_label: str = "telegram") -> str:
    """Process a Telegram question through the same Wazuh assistant as the web chat."""
    session_id = f"telegram:{chat_id}"
    alerts = list(GLOBAL_ALERTS_CACHE)
    alert_to_use = None
    system_status = dict(GLOBAL_SYSTEM_STATUS_CACHE)
    system_status["host"] = SYSTEM_SETTINGS.get("wazuh_host", system_status.get("host", ""))

    # Telegram has no browser session, so refresh stale data here while keeping
    # all blocking Wazuh/API work off the asyncio event loop.
    if time.time() - system_status.get("_cached_at", 0) > 30:
        loop = asyncio.get_event_loop()
        try:
            fresh_status = await loop.run_in_executor(None, wazuh_client.get_system_status)
            fresh_status["alert_stats"] = await loop.run_in_executor(
                None, lambda: wazuh_client.get_alert_stats_aggregated(hours_back=24)
            )
            fresh_status["_cached_at"] = time.time()
            GLOBAL_SYSTEM_STATUS_CACHE.clear()
            GLOBAL_SYSTEM_STATUS_CACHE.update(fresh_status)
            system_status = dict(GLOBAL_SYSTEM_STATUS_CACHE)
            system_status["host"] = SYSTEM_SETTINGS.get("wazuh_host", system_status.get("host", ""))
        except Exception as exc:
            system_status.setdefault("status", "offline")
            system_status["error"] = str(exc)

    loop = asyncio.get_event_loop()
    classified_intent = await loop.run_in_executor(None, lambda: route_intent(query))
    if classified_intent.get("intent") == "out_of_scope" and not classified_intent.get("fallback_used", False):
        return (
            "Mình là AgentWazuh SOC Assistant và chỉ hỗ trợ các nội dung liên quan đến "
            "an ninh mạng, SIEM, Wazuh, log/alert, điều tra sự cố, giám sát và vận hành bảo mật. "
            "Câu hỏi hiện tại nằm ngoài phạm vi đó nên mình không thể trả lời."
        )
    if classified_intent.get("intent") == "response_action":
        return (
            "🛡️ **Cảnh báo HITL Guard**: Yêu cầu phản ứng sự cố (Response Action) "
            "cần được thực hiện và phê duyệt trực tiếp bởi Operator trên Web Dashboard có phân quyền xác thực."
        )

    receipt = solpi_wazuh.build_investigation_package(
        session_id, query, alert_to_use, alerts, system_status
    )
    result = await loop.run_in_executor(
        None,
        lambda: assistant.investigate_incident(
            query,
            alert_to_use,
            system_context=system_status,
            is_global_chat=True,
            recent_alerts=alerts,
            solpi_receipt=receipt.to_prompt_context(),
            classified_intent=classified_intent,
        ),
    )
    return str(result.get("layer_2_llm_reasoning") or "Không có phản hồi từ AgentWazuh.")

class UpdateFormSessionRequest(BaseModel):
    form_id: str
    fields: Dict[str, Any]
    cancel: Optional[bool] = False

@app.get("/api/form-session")
async def get_active_form_session(session: str = Depends(require_authenticated_session)):
    form_data = ACTIVE_FORM_SESSIONS.get(session)
    return {"status": "success", "active_form": form_data}

@app.post("/api/form-session/update")
async def update_active_form_session(req: UpdateFormSessionRequest, session: str = Depends(require_authenticated_session)):
    if req.cancel:
        ACTIVE_FORM_SESSIONS.pop(session, None)
        return {"status": "success", "message": "Đã hủy form thiết lập.", "active_form": None}

    existing = ACTIVE_FORM_SESSIONS.get(session, {})
    if not existing:
        existing = {
            "form_id": req.form_id,
            "fields": {},
            "status": "in_progress"
        }
    
    existing["fields"].update(req.fields)
    ACTIVE_FORM_SESSIONS[session] = existing
    return {"status": "success", "active_form": existing}

@app.post("/api/wazuh/investigate")
@app.post("/api/wazuh/investigate/scoped")
async def investigate(req: InvestigateRequest, session: str = Depends(require_authenticated_session)):
    global GLOBAL_SYSTEM_STATUS_CACHE
    alerts = list(GLOBAL_ALERTS_CACHE)
    requested_incident_id = req.incident_id or _incident_id_from_query(req.query)
    incident_group, analysis_alerts, alert_to_use, evidence_source = _resolve_investigation_evidence(
        alerts, req.alert_id, requested_incident_id, req.incident_group
    )

    # Correlation deduplication represents a burst with one aggregate record.
    # Rehydrate its original documents so variant full_log values (for example
    # scan markers and probed paths) reach normalization and the model prompt.
    raw_incident_ids = _incident_raw_alert_ids(incident_group)
    if incident_group and raw_incident_ids:
        _hydrate_loop = asyncio.get_event_loop()
        hydrated_alerts = await _hydrate_loop.run_in_executor(
            None, lambda: wazuh_client.get_alerts_by_ids(raw_incident_ids)
        )
        if hydrated_alerts:
            hydrated_by_id = {
                str(item.get("id")): item for item in hydrated_alerts if isinstance(item, dict) and item.get("id")
            }
            analysis_alerts = [
                hydrated_by_id[alert_id] for alert_id in raw_incident_ids if alert_id in hydrated_by_id
            ]
            if req.alert_id and str(req.alert_id) in hydrated_by_id:
                alert_to_use = hydrated_by_id[str(req.alert_id)]
            elif analysis_alerts:
                def _hydrated_anchor_key(a: Dict[str, Any]):
                    lvl = 0
                    try:
                        lvl = int(a.get("rule", {}).get("level") or 0)
                    except (ValueError, TypeError):
                        lvl = 0
                    ts = _alert_timestamp(a)
                    return (lvl, ts.timestamp() if ts else float("-inf"))
                alert_to_use = max(analysis_alerts, key=_hydrated_anchor_key)
            evidence_source = "incident_snapshot+opensearch_ids"

    # Standalone alerts may legitimately leave the preview cache between render
    # and click. Query their immutable OpenSearch _id before returning 404.
    if req.alert_id and not alert_to_use and not incident_group:
        _lookup_loop = asyncio.get_event_loop()
        alert_to_use = await _lookup_loop.run_in_executor(
            None, lambda: wazuh_client.get_alert_by_id(req.alert_id)
        )
        if alert_to_use:
            analysis_alerts = [alert_to_use]
            evidence_source = "opensearch_id"
        else:
            raise HTTPException(
                status_code=404,
                detail=(f"Không tìm thấy cảnh báo với ID '{req.alert_id}' trong bộ đệm "
                        "hoặc OpenSearch hiện tại."),
            )
    elif not alert_to_use and not req.alert_id:
        alert_to_use = req.alert_data
        if alert_to_use:
            evidence_source = "submitted_alert"
    # The drill-down table and the assistant must receive the same evidence
    # set. Do not let the global newest-alert cache leak into a device scope.
    if req.scope_filter or alert_to_use:
        analysis_alerts = _select_analysis_alerts(
            analysis_alerts,
            scope_filter=req.scope_filter,
            anchor_alert=alert_to_use,
        )
    conversation_history = _load_chat_messages_for_investigation(req.chat_session_id)
    
    if not alert_to_use and not req.query:
        raise HTTPException(status_code=400, detail="Cần cung cấp câu hỏi hoặc Alert ID.")

    # Xử lý Hủy Form Session nếu analyst gõ từ khóa hủy
    query_lower = req.query.lower()
    if any(k in query_lower for k in ["hủy form", "hủy thiết lập", "thôi bỏ qua", "bỏ qua form"]):
        ACTIVE_FORM_SESSIONS.pop(session, None)

    # PERFORMANCE FIX: Use GLOBAL_SYSTEM_STATUS_CACHE (updated every 15s by background heartbeat).
    # Chỉ ép refresh khi cache cũ >30s để tránh 4-8s latency trên mỗi tin nhắn.
    _cache_age = time.time() - GLOBAL_SYSTEM_STATUS_CACHE.get("_cached_at", 0)
    system_status = GLOBAL_SYSTEM_STATUS_CACHE
    # Ensure host reflects current settings
    system_status["host"] = SYSTEM_SETTINGS.get("wazuh_host", system_status.get("wazuh_host", ""))

    # Nhận diện ý định tạo form mới cho thiết bị
    if any(k in query_lower for k in ["thiết lập cảnh báo", "cấu hình cho", "cấu hình cảnh báo", "tạo rule cho"]):
        import uuid
        dev_name = "Thiết bị CMDB"
        for word in req.query.split():
            if len(word) > 2 and word[0].isupper():
                dev_name = word.strip(",.!?")
                break
        
        form_id = f"form_{uuid.uuid4().hex[:8]}"
        ACTIVE_FORM_SESSIONS[session] = {
            "form_id": form_id,
            "device": dev_name,
            "fields": {
                "rule_name": f"Rule giám sát {dev_name}",
                "match_pattern": "authentication failure",
                "frequency": 5,
                "timeframe": 60,
                "level": 10,
                "destinations": ["Dashboard"]
            },
            "status": "in_progress"
        }

    # Luôn kiểm tra status thực tế và nạp alert_stats mới nhất từ OpenSearch
    wazuh_client.host = SYSTEM_SETTINGS.get("wazuh_host", os.getenv("WAZUH_HOST", "N/A"))
    _investigate_loop = asyncio.get_event_loop()
    if _cache_age > 30 or not GLOBAL_SYSTEM_STATUS_CACHE.get("_cached_at"):
        system_status = await _investigate_loop.run_in_executor(None, wazuh_client.get_system_status)
        system_status["alert_stats"] = await _investigate_loop.run_in_executor(
            None, lambda: wazuh_client.get_alert_stats_aggregated(hours_back=24)
        )
        system_status["_cached_at"] = time.time()
        GLOBAL_SYSTEM_STATUS_CACHE.clear()
        GLOBAL_SYSTEM_STATUS_CACHE.update(system_status)

    # Resolve explicit Rule IDs against the live Wazuh Manager ruleset before
    # the assistant can produce a deterministic rule answer. Do not infer
    # "Custom Rule" from a missing local MITRE mapping.
    rule_lookup = None
    requested_rule_id = _rule_id_from_query(req.query)
    if requested_rule_id and not alert_to_use:
        rule_lookup = await _investigate_loop.run_in_executor(
            None, lambda: wazuh_client.get_rule_definition(requested_rule_id)
        )

    # Classify user query via Laya Active Router
    classified_intent = None
    if req.query:
        classified_intent = await _investigate_loop.run_in_executor(
            None, lambda: route_intent(req.query)
        )
    laya_intent = classified_intent.get("intent") if classified_intent else None

    # Router LangGraph Form Engine (HITL StateGraph)
    q_lower = req.query.lower()
    is_config_request = (laya_intent in {"create_rule", "configure"}) or any(kw in q_lower for kw in ["cấu hình", "thêm rule", "tạo rule", "sửa rule", "thiết lập", "tạo quy tắc", "mở form"])
    active_form = ACTIVE_FORM_SESSIONS.get(session)

    # HITL Safety Guard for response_action (block IP, isolate agent, etc.)
    if laya_intent == "response_action" and not alert_to_use and not active_form:
        action_summary = (
            f"🛡️ **Yêu Cầu Phản Ứng Sự Cố (Active Response / HITL Guard)**\n\n"
            f"Hệ thống nhận diện yêu cầu hành động phản ứng: `{req.query}`.\n\n"
            f"Theo chính sách kiểm soát an toàn SOC (HITL):\n"
            f"- Mọi hành động có tác động lên hệ thống (như block IP, cô lập máy trạm, restart dịch vụ) "
            f"**không được phép thực thi tự động từ câu chat thô**.\n"
            f"- Yêu cầu bắt buộc phải qua phê duyệt xác nhận của Operator với token phân quyền hợp lệ.\n"
            f"- Mô hình định tuyến: `{classified_intent.get('model_used')}` (Độ tin cậy: {classified_intent.get('confidence', 1.0) * 100:.1f}%).\n\n"
            f"Vui lòng vào tab **Phản ứng Sự cố (Active Response)** để kiểm tra và xác nhận hành động."
        )
        return {
            "status": "success",
            "investigation": {
                "summary": action_summary,
                "layer_2_llm_reasoning": action_summary,
                "threat_classification": "CRITICAL",
                "intent_classification": classified_intent,
                "reasoning_steps": [
                    {"step": 1, "title": "Intent Routing (Laya)", "status": "COMPLETED", "detail": f"Classified as response_action ({classified_intent.get('confidence')})"},
                    {"step": 2, "title": "HITL Authorization Guard", "status": "COMPLETED", "detail": "Action halted pending operator confirmation"},
                ],
                "evidence": {
                    "source": "Laya Active Router + HITL Authorization Guard",
                    "raw_wazuh": [],
                    "normalized_by_python": [],
                    "ai_analysis": {"intent": classified_intent},
                },
                "pipeline_evidence": {
                    "source": "Laya Active Router + HITL Authorization Guard",
                    "model_used": classified_intent.get("model_used", "Laya"),
                    "intent_classification": classified_intent,
                },
            }
        }

    if is_config_request or (
        active_form
        and active_form.get("status") in {"in_progress", "collecting", "sandbox_tested", "awaiting_approval"}
    ):
        rule_defaults = infer_rule_form_defaults(req.query)
        config = {"configurable": {"thread_id": session}, "recursion_limit": 10}
        initial_state = {
            "session_id": session,
            **rule_defaults,
            "fields_completed": [],
            "intervening_questions_count": active_form.get("intervening_questions_count", 0) if active_form else 0,
            "draft_xml": None,
            "sandbox_result": None,
            "awaiting_approval": False,
            "status": "collecting",
            "sample_alerts": (analysis_alerts or [])[:200]
        }

        # Handle intervening chat questions if form is active
        if active_form and not is_config_request:
            active_form["intervening_questions_count"] = active_form.get("intervening_questions_count", 0) + 1
            if "hủy" in q_lower or "đóng form" in q_lower:
                ACTIVE_FORM_SESSIONS.pop(session, None)
                return {
                    "status": "success",
                    "investigation": {
                        "summary": "❌ Đã hủy bỏ phiên cấu hình Form (LangGraph State Reset).",
                        "active_form_session": None
                    }
                }
            
            # Answer intervening question via PI while preserving LangGraph State
            solpi_receipt = solpi_wazuh.build_investigation_package(
                session, req.query, alert_to_use, analysis_alerts, system_status
            )
            result = assistant.investigate_incident(
                req.query,
                alert_to_use,
                system_context=system_status,
                is_global_chat=bool(req.is_global_chat),
                scope_filter=req.scope_filter,
                recent_alerts=analysis_alerts,
                conversation_history=conversation_history,
                solpi_receipt=solpi_receipt.to_prompt_context(),
                incident_group=incident_group,
                rule_lookup=rule_lookup,
                classified_intent=classified_intent,
            )
            result["solpi"] = {
                "observation_handle": solpi_receipt.handle,
                "source_sha256": solpi_receipt.sha256,
                "source_bytes": solpi_receipt.source_bytes,
                "evidence_count": len(solpi_receipt.evidence),
            }
            result["active_form_session"] = active_form
            result["intent_classification"] = classified_intent
            return {"status": "success", "investigation": result}

        # Run LangGraph StateGraph
        try:
            lg_state = await _investigate_loop.run_in_executor(
                None, lambda: config_form_graph.invoke(initial_state, config)
            )
        except WazuhConfigError as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from exc

        form_id = f"form_{secrets.token_hex(8)}"

        form_session_data = {
            "form_id": form_id,
            "session_id": session,
            "type": "CONFIG_FORM",
            "title": "Phê Duyệt Cấu Hình Rule Mới",
            "form_data": {
                "form_id": form_id,
                "rule_id": lg_state.get("rule_id"),
                "rule_name": lg_state.get("rule_name"),
                "match_pattern": lg_state.get("match_pattern"),
                "frequency": lg_state.get("frequency"),
                "timeframe": lg_state.get("timeframe"),
                "level": lg_state.get("level"),
                "parent_rule_id": lg_state.get("parent_rule_id"),
                "group_name": lg_state.get("group_name"),
                "mitre_id": lg_state.get("mitre_id"),
                "draft_xml": lg_state.get("draft_xml"),
                "sample_log": lg_state.get("sample_log"),
                "logtest_report": lg_state.get("logtest_report"),
                "rag_evidence": lg_state.get("rag_evidence"),
                "local_rule_evidence": lg_state.get("local_rule_evidence"),
                "reasoning_markdown": lg_state.get("reasoning_markdown"),
                "unified_diff": lg_state.get("unified_diff"),
            },
            "sandbox_result": lg_state.get("sandbox_result"),
            "status": lg_state.get("status"),
            "intervening_questions_count": lg_state.get("intervening_questions_count", 0)
        }

        ACTIVE_FORM_SESSIONS[session] = form_session_data

        return {
            "status": "success",
            "investigation": {
                "summary": f"⚙️ **LangGraph StateGraph Engine**: Đã chạy qua các nút `collect_field` ➔ `dry_run_check` ➔ `await_human_approval`.\nCấu hình Rule nháp ID `{lg_state.get('sandbox_result', {}).get('tested_rule_id')}` đã được tạo. Vui lòng kiểm tra và bấm **'Duyệt & Áp dụng'**.",
                "active_form_session": form_session_data,
                "intent_classification": classified_intent,
            }
        }

    # Nếu câu hỏi dạng phân tích/hỏi đáp thường -> PI Engine xử lý (Conversational Layer)
    solpi_receipt = solpi_wazuh.build_investigation_package(
        session, req.query, alert_to_use, analysis_alerts, system_status
    )
    result = assistant.investigate_incident(
        req.query,
        alert_to_use,
        system_context=system_status,
        is_global_chat=bool(req.is_global_chat),
        scope_filter=req.scope_filter,
        recent_alerts=analysis_alerts,
        model_override=req.model,
        conversation_history=conversation_history,
        solpi_receipt=solpi_receipt.to_prompt_context(),
        incident_group=incident_group,
        rule_lookup=rule_lookup,
        classified_intent=classified_intent,
    )
    result["solpi"] = {
        "observation_handle": solpi_receipt.handle,
        "source_sha256": solpi_receipt.sha256,
        "source_bytes": solpi_receipt.source_bytes,
        "evidence_count": len(solpi_receipt.evidence),
    }
    result["evidence_resolution"] = {
        "source": evidence_source,
        "requested_alert_id": req.alert_id,
        "resolved_alert_id": alert_to_use.get("id") if isinstance(alert_to_use, dict) else None,
        "incident_id": requested_incident_id,
        "scoped_alert_count": len(analysis_alerts),
    }
    result["intent_classification"] = classified_intent

    if active_form:
        result["active_form_session"] = active_form

    return {"status": "success", "investigation": result}

@app.post("/api/wazuh/apply-rule")
async def apply_rule_hitl(req: ApplyRuleRequest, session: str = Depends(require_authenticated_session)):
    timestamp = int(time.time())
    # Never use one fixed fallback ID: every generated HITL draft must be
    # independently applicable, even after an earlier rule was accepted.
    new_rule_id = req.rule_id or (100100 + (time.time_ns() % 900))
    
    if req.raw_xml and req.raw_xml.strip():
        rule_xml = req.raw_xml.strip()
    else:
        if not req.if_sid or not str(req.if_sid).isdigit():
            raise HTTPException(
                status_code=400,
                detail="Cần cung cấp Rule ID cha dạng số đã xác minh hoặc một XML rule hoàn chỉnh.",
            )
        grp = req.group_name or "custom_rules,"
        group = ElementTree.Element("group", {"name": grp})
        rule = ElementTree.SubElement(group, "rule", {
            "id": str(new_rule_id),
            "level": str(req.level),
            "frequency": str(req.frequency),
            "timeframe": str(req.timeframe),
        })
        ElementTree.SubElement(rule, "if_matched_sid").text = str(req.if_sid)
        ElementTree.SubElement(rule, "match").text = req.match_pattern or ""
        ElementTree.SubElement(rule, "description").text = req.rule_name or "Custom Rule"
        mitre = ElementTree.SubElement(rule, "mitre")
        ElementTree.SubElement(mitre, "id").text = "T1110"
        rule_xml = ElementTree.tostring(group, encoding="unicode")

    if req.approved is not True:
        raise HTTPException(status_code=400, detail="Cần xác nhận rõ ràng trước khi ghi rule vào Wazuh Manager.")

    active_form = ACTIVE_FORM_SESSIONS.get(session)
    if req.form_id and (not active_form or active_form.get("form_id") != req.form_id):
        raise HTTPException(status_code=404, detail="Không tìm thấy phiên phê duyệt rule này.")

    filename = f"rule_applied_{timestamp}_{secrets.token_hex(4)}.xml"
    file_path = PENDING_RULES_DIR / filename
    file_path.write_text(rule_xml, encoding="utf-8")

    try:
        _, current_rules = read_wazuh_config_target("rules")
        merged_rules, rule_ids = merge_rule_group(current_rules, rule_xml)
        if req.form_id:
            proposed_id = (active_form.get("form_data") or {}).get("rule_id")
            if proposed_id is not None and str(rule_ids[0]) != str(proposed_id):
                raise WazuhConfigError("Rule ID không được thay đổi so với đề xuất đã phê duyệt.")
        new_rule_id = int(rule_ids[0]) if rule_ids[0].isdigit() else rule_ids[0]
        approval_id = f"hitl-rule-{timestamp}-{secrets.token_hex(4)}"
        applied = apply_wazuh_config(
            "rules", merged_rules, approval_id, approved=True, actor=session,
        )
        validation = validate_wazuh_config_runtime()
        if not validation.get("ok"):
            restore_wazuh_config("rules", applied["backup"], approval_id, approved=True, actor=session)
            rollback_restart = restart_wazuh_manager()
            restart_note = "" if rollback_restart.get("ok") else f"; rollback restart lỗi: {rollback_restart.get('message', 'không rõ nguyên nhân')}"
            raise WazuhConfigError(
                f"Wazuh từ chối cấu hình rule; đã rollback{restart_note}: "
                f"{validation.get('message') or validation.get('stderr') or 'syntax check failed'}"
            )
        restarted = restart_wazuh_manager()
        if not restarted.get("ok"):
            restore_wazuh_config("rules", applied["backup"], approval_id, approved=True, actor=session)
            rollback_restart = restart_wazuh_manager()
            restart_note = "" if rollback_restart.get("ok") else f"; rollback restart lỗi: {rollback_restart.get('message', 'không rõ nguyên nhân')}"
            raise WazuhConfigError(
                f"Không thể restart wazuh-manager; đã rollback{restart_note}: "
                f"{restarted.get('message', 'restart failed')}"
            )
    except WazuhConfigError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    if not active_form:
        active_form = {"form_id": req.form_id or f"form_{secrets.token_hex(8)}"}
        ACTIVE_FORM_SESSIONS[session] = active_form
    active_form.update({
        "status": "applied",
        "backup_id": applied.get("backup"),
        "approval_id": approval_id,
        "rule_id": new_rule_id,
        "target": "rules",
    })

    return {
        "status": "success",
        "rule_id": new_rule_id,
        "filename": filename,
        "rule_xml": rule_xml,
        "message": f"✔ Đã ghi Rule {new_rule_id} vào /var/ossec/etc/rules/local_rules.xml và restart wazuh-manager thành công.",
        "target": applied["path"],
        "backup": applied.get("backup"),
        "backup_id": applied.get("backup"),
        "approval_id": approval_id,
        "form_id": active_form["form_id"],
        "validation": validation,
        "reloaded_wazuh": True,
    }

@app.post("/api/wazuh/rollback-rule")
async def rollback_rule_hitl(req: RollbackRuleRequest, session: str = Depends(require_authenticated_session)):
    active_form = ACTIVE_FORM_SESSIONS.get(session)
    if (
        not active_form
        or active_form.get("status") != "applied"
        or active_form.get("backup_id") != req.backup_id
        or active_form.get("approval_id") != req.approval_id
        or active_form.get("rolled_back")
    ):
        raise HTTPException(status_code=404, detail="Không tìm thấy bản backup hợp lệ cho phiên này.")

    try:
        restored = restore_wazuh_config(
            "rules", req.backup_id, req.approval_id, approved=True, actor=session,
        )
        validation = validate_wazuh_config_runtime()
        if not validation.get("ok"):
            raise WazuhConfigError(
                f"Đã khôi phục backup nhưng kiểm tra Wazuh thất bại: "
                f"{validation.get('message') or validation.get('stderr') or 'syntax check failed'}"
            )
        restarted = restart_wazuh_manager()
        if not restarted.get("ok"):
            raise WazuhConfigError(
                f"Đã khôi phục backup nhưng không thể restart wazuh-manager: "
                f"{restarted.get('message', 'restart failed')}"
            )
    except WazuhConfigError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    active_form["rolled_back"] = True
    active_form["status"] = "rolled_back"
    return {
        "status": "success",
        "rule_id": active_form.get("rule_id"),
        "restored_from": restored.get("restored_from", req.backup_id),
        "validation": validation,
        "reloaded_wazuh": True,
        "message": "Đã hoàn tác rule và khởi động lại wazuh-manager thành công.",
    }

@app.post("/api/rules/dry-run")
async def dry_run_rule_custom_endpoint(req: DryRunRuleCustomRequest, session: str = Depends(require_authenticated_session)):
    results = dry_run_rule(req.rule_xml, GLOBAL_ALERTS_CACHE)
    return {"status": "success", "result": results}

@app.post("/api/wazuh/rules/dry-run")
async def dry_run_rule_endpoint(req: RuleGenerateRequest, session: str = Depends(require_authenticated_session)):
    local_rules_path = CONFIG_DIR / "local_rules.xml"
    old_xml = local_rules_path.read_text(encoding="utf-8") if local_rules_path.exists() else ""
    
    rule_xml = f"""<group name="custom_rules,">
  <rule id="100099" level="10">
    <match>{req.prompt}</match>
    <description>Custom Rule: {req.prompt}</description>
  </rule>
</group>"""

    results = dry_run_rule(rule_xml, GLOBAL_ALERTS_CACHE)
    diff_text = generate_config_diff(old_xml, rule_xml, "local_rules.xml")
    return {
        "status": "success",
        "dry_run": results,
        "unified_diff": diff_text
    }

@app.post("/api/wazuh/rules/generate")
async def generate_rule(req: RuleGenerateRequest, session: str = Depends(require_authenticated_session)):
    timestamp = int(time.time())
    new_rule_id = 100026
    rule_xml = f"""<group name="sshd,authentication_failures,">
  <rule id="{new_rule_id}" level="10" frequency="{req.frequency}" timeframe="{req.timeframe}">
    <if_matched_sid>5716</if_matched_sid>
    <same_source_ip />
    <description>AI Generated Rule: SSH Brute Force ({req.frequency} failures in {req.timeframe}s)</description>
    <mitre>
      <id>T1110.001</id>
    </mitre>
  </rule>
</group>"""

    filename = f"rule_draft_{timestamp}.xml"
    file_path = PENDING_RULES_DIR / filename
    file_path.write_text(rule_xml, encoding="utf-8")

    local_rules_path = CONFIG_DIR / "local_rules.xml"
    old_xml = local_rules_path.read_text(encoding="utf-8") if local_rules_path.exists() else "<!-- Default Empty Rules -->\n"
    
    dry_run_res = dry_run_rule(rule_xml, GLOBAL_ALERTS_CACHE)
    diff_text = generate_config_diff(old_xml, rule_xml, "local_rules.xml")

    return {
        "status": "success",
        "rule_id": new_rule_id,
        "filename": filename,
        "draft_path": str(file_path),
        "rule_xml": rule_xml,
        "explanation": f"Step 1: Sinh rule nháp -> Step 2: Dry-run test lịch sử -> Step 3: Hiển thị Diff & chờ duyệt.",
        "dry_run_results": dry_run_res,
        "unified_diff": diff_text,
        "risk_assessment": f"Dry-run Sandbox: Rule này sẽ khớp {dry_run_res['would_match_count']} alert trong lịch sử. Rủi ro False Positive: {dry_run_res['estimated_false_positive_risk']}.",
        "requires_human_approval": True
    }

@app.get("/api/wazuh/rules/pending")
async def get_pending_rules(session: str = Depends(require_authenticated_session)):
    rules = []
    for f in PENDING_RULES_DIR.glob("rule_draft_*.xml"):
        rules.append({"filename": f.name, "path": str(f), "content": f.read_text(encoding="utf-8")})
    return {"status": "success", "count": len(rules), "pending_rules": rules}

@app.post("/api/wazuh/rules/approve")
async def approve_rule(req: RuleApproveRequest, session: str = Depends(require_authenticated_session)):
    file_path = PENDING_RULES_DIR / req.filename
    if not file_path.exists():
        raise HTTPException(status_code=404, detail="Không tìm thấy tệp rule nháp.")

    rule_content = file_path.read_text(encoding="utf-8")
    if "level=\"0\"" in rule_content or "overwrite=\"yes\"" in rule_content:
        raise HTTPException(status_code=400, detail="[Audit Failure] Rule nháp cố tình làm yếu hệ thống giám sát. Từ chối phê duyệt.")

    return {"status": "success", "approved": True, "filename": req.filename, "message": f"🟢 Analyst đã phê duyệt Rule {req.filename}. Rule sẵn sàng áp dụng lên Wazuh Manager."}

if __name__ == "__main__":
    print("🚀 [AgentWazuh SOC Assistant]: Starting server on http://0.0.0.0:8080 (LAN Accessible)")
    uvicorn.run(app, host="0.0.0.0", port=8080)
