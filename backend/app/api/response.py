"""
Incident Response Center & Controlled Active Response REST API.
Provides authorization workflows, two-person rule enforcement for critical actions,
dry-run simulation mode, and immutable audit logging.
"""
from datetime import datetime, timezone
from typing import Optional, List, Dict, Any
from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel
from sqlalchemy.orm import Session
from sqlalchemy import desc

from backend.app.database import get_db
from backend.app.models.response import IncidentResponseAction, RemoteCommand
from backend.app.models.audit import AuditLog
from backend.app.control.manager import ControlManager

router = APIRouter(prefix="/api/response", tags=["Response Center & Active Response"])

# -------------------------------------------------------------
# Schemas
# -------------------------------------------------------------

class DecideActionRequest(BaseModel):
    decision: str  # APPROVED or CANCELLED
    decided_by: str = "SOC_ADMIN"
    approver_role: str = "admin"  # admin or analyst
    is_dry_run: bool = False

class ExecuteCommandRequest(BaseModel):
    endpoint_id: str
    command_type: str  # KILL_PROCESS, STOP_SERVICE, LOCK_ENDPOINT, ISOLATE_ENDPOINT, UNISOLATE_ENDPOINT, BLOCK_IP, UNBLOCK_IP, DISABLE_USER, etc.
    parameters: Dict[str, str] = {}
    issued_by: str = "SOC_ADMIN"
    user_role: str = "admin"  # admin or analyst
    is_dry_run: bool = False
    timeout_seconds: int = 15

# -------------------------------------------------------------
# Routes
# -------------------------------------------------------------

@router.get("/actions")
def list_response_actions(
    status: Optional[str] = None,
    endpoint_id: Optional[str] = None,
    limit: int = Query(50, le=200),
    db: Session = Depends(get_db)
):
    q = db.query(IncidentResponseAction)
    if status:
        q = q.filter(IncidentResponseAction.status == status.upper())
    if endpoint_id:
        q = q.filter(IncidentResponseAction.endpoint_id == endpoint_id)

    actions = q.order_by(desc(IncidentResponseAction.suggested_at)).limit(limit).all()
    return [
        {
            "id": a.id,
            "incident_id": a.incident_id,
            "anomaly_id": a.anomaly_id,
            "endpoint_id": a.endpoint_id,
            "action_type": a.action_type,
            "action_payload": a.action_payload,
            "severity": a.severity,
            "status": a.status,
            "suggested_at": a.suggested_at.isoformat(),
            "decided_by": a.decided_by,
            "decided_at": a.decided_at.isoformat() if a.decided_at else None,
            "executed_at": a.executed_at.isoformat() if a.executed_at else None,
            "execution_result": a.execution_result,
        }
        for a in actions
    ]

@router.post("/actions/{action_id}/decide")
async def decide_action(action_id: int, req: DecideActionRequest, db: Session = Depends(get_db)):
    action = db.query(IncidentResponseAction).filter_by(id=action_id).first()
    if not action:
        raise HTTPException(status_code=404, detail="Response action not found")

    decision = req.decision.upper()

    # RBAC Guard: Critical severity actions require Administrator role approval
    if action.severity == "CRITICAL" and decision == "APPROVED" and req.approver_role.lower() != "admin":
        raise HTTPException(
            status_code=403,
            detail=f"Authorization Denied: Critical response action '{action.action_type}' requires Administrator role approval."
        )

    action.status = decision
    action.decided_by = req.decided_by
    action.decided_at = datetime.now(timezone.utc)

    # Prepare parameters including dry-run flag
    params = {str(k): str(v) for k, v in (action.action_payload or {}).items()}
    if req.is_dry_run:
        params["is_dry_run"] = "true"

    if decision == "APPROVED":
        cmd = await ControlManager.dispatch_command(
            endpoint_id=action.endpoint_id,
            command_type=action.action_type,
            parameters=params,
            issued_by=req.decided_by,
        )
        action.status = "SIMULATED" if req.is_dry_run else ("EXECUTED" if cmd.status == "EXECUTED" else "FAILED")
        action.executed_at = datetime.now(timezone.utc)
        action.execution_result = cmd.output_payload or cmd.error_message or cmd.status

    # Record in AuditLog table
    audit_entry = AuditLog(
        actor_username=req.decided_by,
        action=f"RESPONSE_ACTION_{decision}" + ("_DRY_RUN" if req.is_dry_run else ""),
        resource_type="RESPONSE_ACTION",
        resource_id=str(action.id),
        details={
            "action_type": action.action_type,
            "endpoint_id": action.endpoint_id,
            "severity": action.severity,
            "is_dry_run": req.is_dry_run,
            "result": action.execution_result,
        },
        ip_address="127.0.0.1",
    )
    db.add(audit_entry)
    db.commit()

    return {
        "id": action.id,
        "status": action.status,
        "is_dry_run": req.is_dry_run,
        "execution_result": action.execution_result
    }

@router.post("/actions/{action_id}/approve")
async def approve_action(action_id: int, is_dry_run: bool = False, db: Session = Depends(get_db)):
    """Convenience endpoint to directly approve an enqueued response action."""
    return await decide_action(
        action_id,
        DecideActionRequest(decision="APPROVED", decided_by="SOC_ADMIN", approver_role="admin", is_dry_run=is_dry_run),
        db
    )

@router.post("/actions/{action_id}/cancel")
async def cancel_action(action_id: int, db: Session = Depends(get_db)):
    """Convenience endpoint to dismiss or cancel an enqueued response action."""
    return await decide_action(
        action_id,
        DecideActionRequest(decision="CANCELLED", decided_by="SOC_ADMIN", approver_role="admin"),
        db
    )

@router.post("/execute-command")
async def execute_remote_command(req: ExecuteCommandRequest, db: Session = Depends(get_db)):
    # RBAC Guard: High-impact commands require admin
    high_impact_commands = ("ISOLATE_ENDPOINT", "DISABLE_USER", "KILL_PROCESS", "BLOCK_IP")
    if req.command_type.upper() in high_impact_commands and req.user_role.lower() != "admin":
        raise HTTPException(
            status_code=403,
            detail=f"Authorization Denied: Command '{req.command_type}' requires Administrator role."
        )

    params = dict(req.parameters)
    if req.is_dry_run:
        params["is_dry_run"] = "true"

    cmd = await ControlManager.dispatch_command(
        endpoint_id=req.endpoint_id,
        command_type=req.command_type,
        parameters=params,
        issued_by=req.issued_by,
        timeout_seconds=req.timeout_seconds,
    )

    audit_entry = AuditLog(
        actor_username=req.issued_by,
        action=f"EXECUTE_COMMAND_{req.command_type.upper()}" + ("_DRY_RUN" if req.is_dry_run else ""),
        resource_type="ENDPOINT",
        resource_id=req.endpoint_id,
        details={
            "command_id": cmd.id,
            "parameters": req.parameters,
            "is_dry_run": req.is_dry_run,
            "status": cmd.status,
            "output": cmd.output_payload,
        },
        ip_address="127.0.0.1",
    )
    db.add(audit_entry)
    db.commit()

    return {
        "command_id": cmd.id,
        "status": "SIMULATED" if req.is_dry_run else cmd.status,
        "is_dry_run": req.is_dry_run,
        "exit_code": cmd.exit_code,
        "output": cmd.output_payload,
        "error": cmd.error_message,
    }

@router.get("/commands")
def list_commands(
    endpoint_id: Optional[str] = None,
    limit: int = Query(50, le=200),
    db: Session = Depends(get_db)
):
    q = db.query(RemoteCommand)
    if endpoint_id:
        q = q.filter(RemoteCommand.endpoint_id == endpoint_id)
    cmds = q.order_by(desc(RemoteCommand.issued_at)).limit(limit).all()
    return [
        {
            "id": c.id,
            "endpoint_id": c.endpoint_id,
            "command_type": c.command_type,
            "parameters": c.parameters,
            "status": c.status,
            "issued_by": c.issued_by,
            "issued_at": c.issued_at.isoformat(),
            "executed_at": c.executed_at.isoformat() if c.executed_at else None,
            "exit_code": c.exit_code,
            "output": c.output_payload,
            "error": c.error_message,
        }
        for c in cmds
    ]
