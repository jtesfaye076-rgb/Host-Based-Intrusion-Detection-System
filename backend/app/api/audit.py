"""
Audit Log REST API.
Provides immutable query and inspection endpoints for SOC administrative operations,
response action decisions, authentication events, and command executions.
"""
from typing import Optional, List, Dict, Any
from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel
from sqlalchemy.orm import Session
from sqlalchemy import desc

from backend.app.database import get_db
from backend.app.models.audit import AuditLog

router = APIRouter(prefix="/api/audit", tags=["Audit Logging & Compliance"])

# -------------------------------------------------------------
# Schemas
# -------------------------------------------------------------

class AuditLogItem(BaseModel):
    id: int
    timestamp: str
    actor_username: str
    action: str
    resource_type: str
    resource_id: Optional[str]
    details: Dict[str, Any]
    ip_address: Optional[str]

class AuditLogListResponse(BaseModel):
    total_count: int
    items: List[AuditLogItem]

class CreateAuditRequest(BaseModel):
    actor_username: str
    action: str
    resource_type: str
    resource_id: Optional[str] = None
    details: Dict[str, Any] = {}
    ip_address: Optional[str] = "127.0.0.1"

# -------------------------------------------------------------
# Routes
# -------------------------------------------------------------

@router.get("", response_model=AuditLogListResponse)
def list_audit_logs(
    actor_username: Optional[str] = Query(None, description="Filter by actor username"),
    action: Optional[str] = Query(None, description="Filter by action name"),
    resource_type: Optional[str] = Query(None, description="Filter by resource type"),
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
):
    """Returns chronologically ordered audit logs with multi-field filtering."""
    q = db.query(AuditLog)

    if actor_username:
        q = q.filter(AuditLog.actor_username == actor_username)
    if action:
        q = q.filter(AuditLog.action.ilike(f"%{action}%"))
    if resource_type:
        q = q.filter(AuditLog.resource_type == resource_type.upper())

    total_count = q.count()
    records = q.order_by(desc(AuditLog.timestamp)).offset(offset).limit(limit).all()

    items = [
        AuditLogItem(
            id=r.id,
            timestamp=r.timestamp.isoformat(),
            actor_username=r.actor_username,
            action=r.action,
            resource_type=r.resource_type,
            resource_id=r.resource_id,
            details=r.details or {},
            ip_address=r.ip_address,
        )
        for r in records
    ]

    return AuditLogListResponse(total_count=total_count, items=items)

@router.post("", response_model=Dict[str, Any])
def record_audit_event(req: CreateAuditRequest, db: Session = Depends(get_db)):
    """Appends an administrative audit record."""
    log = AuditLog(
        actor_username=req.actor_username,
        action=req.action.upper(),
        resource_type=req.resource_type.upper(),
        resource_id=req.resource_id,
        details=req.details,
        ip_address=req.ip_address,
    )
    db.add(log)
    db.commit()
    return {"status": "RECORDED", "audit_id": log.id}
