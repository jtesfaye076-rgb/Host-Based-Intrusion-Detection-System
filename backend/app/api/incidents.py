from datetime import datetime, timezone
from typing import Optional, List
from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel
from sqlalchemy.orm import Session
from sqlalchemy import desc

from backend.app.database import get_db
from backend.app.models.incident import CorrelationIncident

router = APIRouter(prefix="/api/incidents", tags=["Incidents"])

class UpdateIncidentRequest(BaseModel):
    status: str
    notes: Optional[str] = None

@router.get("")
def list_incidents(
    endpoint_id: Optional[str] = None,
    status: Optional[str] = None,
    limit: int = Query(50, le=200),
    db: Session = Depends(get_db)
):
    q = db.query(CorrelationIncident)
    if endpoint_id:
        q = q.filter(CorrelationIncident.endpoint_id == endpoint_id)
    if status:
        q = q.filter(CorrelationIncident.status == status.upper())

    incidents = q.order_by(desc(CorrelationIncident.created_at)).limit(limit).all()
    return [
        {
            "id": inc.id,
            "incident_uuid": inc.incident_uuid,
            "endpoint_id": inc.endpoint_id,
            "title": inc.title,
            "description": inc.description,
            "severity": inc.severity,
            "status": inc.status,
            "signals": inc.signals,
            "created_at": inc.created_at.isoformat(),
            "resolved_at": inc.resolved_at.isoformat() if inc.resolved_at else None,
            "analyst_notes": inc.analyst_notes,
        }
        for inc in incidents
    ]

@router.post("/{incident_id}/status")
def update_incident_status(incident_id: int, req: UpdateIncidentRequest, db: Session = Depends(get_db)):
    inc = db.query(CorrelationIncident).filter_by(id=incident_id).first()
    if not inc:
        raise HTTPException(status_code=404, detail="Incident not found")
    
    inc.status = req.status.upper()
    if req.notes:
        inc.analyst_notes = req.notes
    if inc.status in ("RESOLVED", "CLOSED"):
        inc.resolved_at = datetime.now(timezone.utc)
    db.commit()
    return {"id": inc.id, "status": inc.status, "notes": inc.analyst_notes}
