from datetime import datetime, timezone, timedelta
from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session
from sqlalchemy import func

from backend.app.database import get_db
from backend.app.config import settings
from backend.app.models.endpoint import Endpoint
from backend.app.models.anomaly import AnomalyRecord
from backend.app.models.incident import CorrelationIncident
from backend.app.models.win_events import WindowsEventRecord
from backend.app.models.response import IncidentResponseAction
from backend.app.models.threat_intel import ThreatIntelHash

router = APIRouter(prefix="/api/overview", tags=["SOC Overview"])

@router.get("/kpis")
def get_kpis(db: Session = Depends(get_db)):
    now = datetime.now(timezone.utc)
    threshold = now - timedelta(seconds=settings.AGENT_OFFLINE_THRESHOLD_SECONDS)

    from backend.app.config import DeploymentMode

    if settings.DEPLOYMENT_MODE == DeploymentMode.STANDALONE:
        total_endpoints = 1
        online_endpoints = 1
        offline_endpoints = 0
    else:
        total_endpoints = db.query(func.count(Endpoint.id)).scalar() or 0
        online_endpoints = db.query(func.count(Endpoint.id)).filter(Endpoint.last_heartbeat >= threshold).scalar() or 0
        offline_endpoints = max(0, total_endpoints - online_endpoints)

    open_anomalies = db.query(func.count(AnomalyRecord.id)).filter(AnomalyRecord.status == "OPEN").scalar() or 0
    critical_incidents = db.query(func.count(CorrelationIncident.id)).filter(CorrelationIncident.status == "OPEN").scalar() or 0
    awaiting_actions = db.query(func.count(IncidentResponseAction.id)).filter(IncidentResponseAction.status == "AWAITING_DECISION").scalar() or 0
    total_hashes = db.query(func.count(ThreatIntelHash.id)).scalar() or 0
    total_events = db.query(func.count(WindowsEventRecord.id)).scalar() or 0

    return {
        "deployment_mode": settings.DEPLOYMENT_MODE.value.upper(),
        "local_hostname": settings.LOCAL_HOSTNAME,
        "local_endpoint_id": settings.LOCAL_ENDPOINT_ID,
        "total_endpoints": total_endpoints,
        "online_endpoints": online_endpoints,
        "offline_endpoints": offline_endpoints,
        "open_anomalies": open_anomalies,
        "critical_incidents": critical_incidents,
        "awaiting_actions": awaiting_actions,
        "total_threat_hashes": total_hashes,
        "total_windows_events": total_events,
    }

@router.get("/threat-radar")
def get_threat_radar(db: Session = Depends(get_db)):
    # Group open anomalies by rule_id or detection category
    sev_counts = dict(
        db.query(AnomalyRecord.severity, func.count(AnomalyRecord.id))
        .filter(AnomalyRecord.status == "OPEN")
        .group_by(AnomalyRecord.severity)
        .all()
    )

    type_counts = dict(
        db.query(AnomalyRecord.detection_type, func.count(AnomalyRecord.id))
        .filter(AnomalyRecord.status == "OPEN")
        .group_by(AnomalyRecord.detection_type)
        .all()
    )

    return {
        "severity_breakdown": {
            "CRITICAL": sev_counts.get("CRITICAL", 0),
            "HIGH": sev_counts.get("HIGH", 0),
            "MEDIUM": sev_counts.get("MEDIUM", 0),
            "LOW": sev_counts.get("LOW", 0),
        },
        "detection_modes": {
            "RULE": type_counts.get("RULE", 0),
            "STATISTICAL": type_counts.get("STATISTICAL", 0),
        }
    }
