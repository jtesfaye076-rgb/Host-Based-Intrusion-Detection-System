"""
System & Mode Management REST API.
Exposes deployment mode status, preflight diagnostics, local computer identity,
subsystem health, and Common Event Model endpoints.
"""
from typing import List, Optional, Dict, Any
from datetime import datetime, timezone
from fastapi import APIRouter, Depends, Query, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session
from sqlalchemy import desc

from backend.app.config import settings
from backend.app.database import get_db
from backend.app.preflight import run_preflight_checks
from backend.app.models.common_event import CommonSecurityEvent
from backend.app.models.endpoint import Endpoint
from backend.app.engine.queue import event_queue
from backend.app.engine.local_collector import local_collector

router = APIRouter(prefix="/api/system", tags=["System Management & Modes"])

# -------------------------------------------------------------
# Pydantic Schemas
# -------------------------------------------------------------

class ModeStatusResponse(BaseModel):
    deployment_mode: str
    role: str
    local_hostname: str
    local_endpoint_id: str
    is_privileged: bool
    overall_health: str
    grpc_mtls_enabled: bool
    database_dialect: str
    server_time: str

class CommonEventCreate(BaseModel):
    endpoint_id: Optional[str] = None
    hostname: Optional[str] = None
    collector: str
    source: str
    category: str
    event_type: str
    severity: str = "INFORMATIONAL"
    file_path: Optional[str] = None
    process_name: Optional[str] = None
    pid: Optional[int] = None
    username: Optional[str] = None
    source_ip: Optional[str] = None
    destination_ip: Optional[str] = None
    sha256_hash: Optional[str] = None
    data: Dict[str, Any] = Field(default_factory=dict)
    collection_status: str = "SUCCESS"
    error_message: Optional[str] = None

class CommonEventResponse(BaseModel):
    id: str
    event_timestamp: str
    ingest_timestamp: str
    endpoint_id: str
    hostname: str
    collector: str
    source: str
    category: str
    event_type: str
    severity: str
    file_path: Optional[str]
    process_name: Optional[str]
    pid: Optional[int]
    username: Optional[str]
    source_ip: Optional[str]
    destination_ip: Optional[str]
    sha256_hash: Optional[str]
    data: Dict[str, Any]
    collection_status: str
    error_message: Optional[str]

# -------------------------------------------------------------
# Endpoints
# -------------------------------------------------------------

@router.get("/mode", response_model=ModeStatusResponse)
def get_deployment_mode():
    """Returns the active deployment mode, local host identity, and privilege status."""
    from backend.app.config import DeploymentMode
    report = run_preflight_checks()
    db_check = [c for c in report["checks"] if c["component"] == "Database Storage"]
    dialect = db_check[0]["details"] if db_check else "SQLite"
    role = "standalone_host" if settings.DEPLOYMENT_MODE == DeploymentMode.STANDALONE else "central_server"

    return {
        "deployment_mode": settings.DEPLOYMENT_MODE.value.upper(),
        "role": role,
        "local_hostname": settings.LOCAL_HOSTNAME,
        "local_endpoint_id": settings.LOCAL_ENDPOINT_ID,
        "is_privileged": report["is_privileged"],
        "overall_health": report["overall_status"],
        "grpc_mtls_enabled": settings.GRPC_MTLS_ENABLED,
        "database_dialect": dialect,
        "server_time": datetime.now(timezone.utc).isoformat(),
    }

@router.get("/preflight")
def get_preflight_diagnostics():
    """Runs on-demand preflight diagnostics and returns the full report."""
    return run_preflight_checks()

@router.get("/events", response_model=List[CommonEventResponse])
def list_common_events(
    endpoint_id: Optional[str] = Query(None, description="Filter by endpoint ID"),
    collector: Optional[str] = Query(None, description="Filter by collector (e.g., WIN_EVENT, FIM, PROCESS)"),
    category: Optional[str] = Query(None, description="Filter by category (e.g., AUTHENTICATION, INTEGRITY)"),
    severity: Optional[str] = Query(None, description="Filter by severity (e.g., HIGH, CRITICAL)"),
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
):
    """Query normalized common security events across local and remote endpoints."""
    query = db.query(CommonSecurityEvent)

    if endpoint_id:
        query = query.filter(CommonSecurityEvent.endpoint_id == endpoint_id)
    if collector:
        query = query.filter(CommonSecurityEvent.collector == collector.upper())
    if category:
        query = query.filter(CommonSecurityEvent.category == category.upper())
    if severity:
        query = query.filter(CommonSecurityEvent.severity == severity.upper())

    records = query.order_by(desc(CommonSecurityEvent.event_timestamp)).offset(offset).limit(limit).all()

    return [
        {
            "id": r.id,
            "event_timestamp": r.event_timestamp.isoformat() if r.event_timestamp else "",
            "ingest_timestamp": r.ingest_timestamp.isoformat() if r.ingest_timestamp else "",
            "endpoint_id": r.endpoint_id,
            "hostname": r.hostname,
            "collector": r.collector,
            "source": r.source,
            "category": r.category,
            "event_type": r.event_type,
            "severity": r.severity,
            "file_path": r.file_path,
            "process_name": r.process_name,
            "pid": r.pid,
            "username": r.username,
            "source_ip": r.source_ip,
            "destination_ip": r.destination_ip,
            "sha256_hash": r.sha256_hash,
            "data": r.data or {},
            "collection_status": r.collection_status,
            "error_message": r.error_message,
        }
        for r in records
    ]

@router.post("/events", response_model=Dict[str, Any])
async def ingest_common_event(event: CommonEventCreate, db: Session = Depends(get_db)):
    """Ingest an event formatted according to the Common Event Model into the processing queue."""
    ep_id = event.endpoint_id or settings.LOCAL_ENDPOINT_ID
    host = event.hostname or settings.LOCAL_HOSTNAME

    # Ensure endpoint exists in DB
    ep = db.query(Endpoint).filter_by(id=ep_id).first()
    if not ep:
        ep = Endpoint(
            id=ep_id,
            hostname=host,
            ip_address="127.0.0.1",
            os_name="Windows",
            status="ONLINE",
        )
        db.add(ep)
        db.commit()

    payload = {
        "endpoint_id": ep_id,
        "hostname": host,
        "collector": event.collector.upper(),
        "source": event.source,
        "category": event.category.upper(),
        "event_type": event.event_type,
        "severity": event.severity.upper(),
        "file_path": event.file_path,
        "process_name": event.process_name,
        "pid": event.pid,
        "username": event.username,
        "source_ip": event.source_ip,
        "destination_ip": event.destination_ip,
        "sha256_hash": event.sha256_hash,
        "data": event.data,
        "collection_status": event.collection_status,
        "error_message": event.error_message,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }

    # Queue into async ingestion worker
    await event_queue.put("common_event", payload)
    return {"status": "QUEUED", "endpoint_id": ep_id, "collector": event.collector}

@router.get("/collector-status")
def get_collector_status():
    """Returns live diagnostic, channel status, privilege, and coverage report for all collectors."""
    status = local_collector.get_collector_status()
    status["deployment_mode"] = settings.DEPLOYMENT_MODE.value.upper()
    win_ev = status.get("windows_events", {})
    status["is_admin"] = win_ev.get("is_admin", False)
    sec_ch = win_ev.get("channels", {}).get("Security", {"status": "UNKNOWN"})
    status["security_channel"] = sec_ch
    return status

