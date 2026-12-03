from typing import Optional, List
from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel
from sqlalchemy.orm import Session
from sqlalchemy import desc

from backend.app.database import get_db
from backend.app.models.anomaly import AnomalyRecord

router = APIRouter(prefix="/api/anomalies", tags=["Anomalies"])

class UpdateStatusRequest(BaseModel):
    status: str  # OPEN, ACKNOWLEDGED, RESOLVED, FALSE_POSITIVE

@router.get("")
def list_anomalies(
    endpoint_id: Optional[str] = None,
    severity: Optional[str] = None,
    status: Optional[str] = None,
    detection_type: Optional[str] = None,
    limit: int = Query(50, le=200),
    db: Session = Depends(get_db)
):
    q = db.query(AnomalyRecord)
    if endpoint_id:
        q = q.filter(AnomalyRecord.endpoint_id == endpoint_id)
    if severity:
        q = q.filter(AnomalyRecord.severity == severity.upper())
    if status:
        q = q.filter(AnomalyRecord.status == status.upper())
    if detection_type:
        q = q.filter(AnomalyRecord.detection_type == detection_type.upper())

    anomalies = q.order_by(desc(AnomalyRecord.timestamp)).limit(limit).all()
    return [
        {
            "id": a.id,
            "endpoint_id": a.endpoint_id,
            "timestamp": a.timestamp.isoformat(),
            "detection_type": a.detection_type,
            "rule_id": a.rule_id,
            "title": a.title,
            "severity": a.severity,
            "metric_name": a.metric_name,
            "z_score": a.z_score,
            "baseline_mean": a.baseline_mean,
            "baseline_std_dev": a.baseline_std_dev,
            "observed_value": a.observed_value,
            "plain_english_evidence": a.plain_english_evidence,
            "status": a.status,
            "details": a.details,
        }
        for a in anomalies
    ]

@router.get("/{anomaly_id}")
def get_anomaly(anomaly_id: int, db: Session = Depends(get_db)):
    a = db.query(AnomalyRecord).filter_by(id=anomaly_id).first()
    if not a:
        raise HTTPException(status_code=404, detail="Anomaly not found")
    return {
        "id": a.id,
        "endpoint_id": a.endpoint_id,
        "timestamp": a.timestamp.isoformat(),
        "detection_type": a.detection_type,
        "rule_id": a.rule_id,
        "title": a.title,
        "severity": a.severity,
        "metric_name": a.metric_name,
        "z_score": a.z_score,
        "baseline_mean": a.baseline_mean,
        "baseline_std_dev": a.baseline_std_dev,
        "observed_value": a.observed_value,
        "plain_english_evidence": a.plain_english_evidence,
        "status": a.status,
        "details": a.details,
    }

@router.post("/{anomaly_id}/status")
def update_anomaly_status(anomaly_id: int, req: UpdateStatusRequest, db: Session = Depends(get_db)):
    a = db.query(AnomalyRecord).filter_by(id=anomaly_id).first()
    if not a:
        raise HTTPException(status_code=404, detail="Anomaly not found")
    a.status = req.status.upper()
    db.commit()
    return {"id": a.id, "status": a.status}
