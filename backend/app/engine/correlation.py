"""
Multi-Signal Correlation Engine.
Correlates security events and anomalies within a 1-hour temporal window per host.
When >= 2 distinct signals intersect, creates a prioritized CorrelationIncident.
"""
import uuid
from datetime import datetime, timezone, timedelta
from typing import Optional, List, Dict, Any
from sqlalchemy.orm import Session
from sqlalchemy import func

from backend.app.config import settings
from backend.app.models.anomaly import AnomalyRecord
from backend.app.models.incident import CorrelationIncident
from backend.app.models.response import IncidentResponseAction

class CorrelationEngine:
    @staticmethod
    def evaluate_correlations(db: Session, endpoint_id: str) -> Optional[CorrelationIncident]:
        """
        Inspects anomalies recorded in the last 1-hour window for endpoint_id.
        If >= 2 distinct rule or statistical anomalies intersect, generates or updates a CorrelationIncident.
        """
        one_hour_ago = datetime.now(timezone.utc) - timedelta(seconds=settings.CORRELATION_WINDOW_SECONDS)

        recent_anomalies = (
            db.query(AnomalyRecord)
            .filter(
                AnomalyRecord.endpoint_id == endpoint_id,
                AnomalyRecord.timestamp >= one_hour_ago,
                AnomalyRecord.status == "OPEN",
            )
            .all()
        )

        if len(recent_anomalies) < 2:
            return None

        # Check distinct rule categories
        rule_ids = set(a.rule_id for a in recent_anomalies)
        if len(rule_ids) < 2:
            # Need at least 2 distinct signal types to constitute multi-signal correlation
            return None

        # Check if an OPEN incident already exists for this endpoint within the window
        existing_incident = (
            db.query(CorrelationIncident)
            .filter(
                CorrelationIncident.endpoint_id == endpoint_id,
                CorrelationIncident.status == "OPEN",
                CorrelationIncident.created_at >= one_hour_ago,
            )
            .first()
        )

        signal_payload = [
            {
                "anomaly_id": a.id,
                "rule_id": a.rule_id,
                "title": a.title,
                "severity": a.severity,
                "timestamp": a.timestamp.isoformat(),
            }
            for a in recent_anomalies
        ]

        if existing_incident:
            existing_incident.signals = signal_payload
            existing_incident.description = (
                f"Multi-signal correlation detected {len(recent_anomalies)} converging anomaly signals "
                f"({', '.join(sorted(rule_ids))}) on endpoint {endpoint_id} within the active 1-hour window."
            )
            db.add(existing_incident)
            db.commit()
            return existing_incident

        # Determine composite severity and title
        has_auth = any("AUTH" in r or "AE-02" in r or "AE-03" in r for r in rule_ids)
        has_priv = any("AE-03" in r or "AE-04" in r for r in rule_ids)
        has_proc_or_fim = any("FIM" in r or "PROC" in r or "STAT-CPU" in r for r in rule_ids)

        if has_auth and has_priv:
            title = "CRITICAL: Possible Account Compromise & Privilege Escalation"
            severity = "CRITICAL"
        elif has_priv and has_proc_or_fim:
            title = "CRITICAL: Suspicious System Tampering & Execution"
            severity = "CRITICAL"
        else:
            title = f"HIGH: Multi-Signal Threat Convergence ({len(rule_ids)} Signal Vectors)"
            severity = "HIGH"

        incident_code = f"INC-{datetime.now(timezone.utc).strftime('%Y%m%d')}-{uuid.uuid4().hex[:6].upper()}"
        description = (
            f"Multi-signal correlation detected {len(recent_anomalies)} converging anomaly signals "
            f"({', '.join(sorted(rule_ids))}) on endpoint {endpoint_id} within a 1-hour temporal window."
        )

        incident = CorrelationIncident(
            incident_uuid=incident_code,
            endpoint_id=endpoint_id,
            title=title,
            description=description,
            severity=severity,
            status="OPEN",
            signals=signal_payload,
        )
        db.add(incident)
        db.commit()

        # Propose automated containment action in Response Center
        action = IncidentResponseAction(
            incident_id=incident.id,
            endpoint_id=endpoint_id,
            action_type="LOCK_WORKSTATION",
            action_payload={"reason": f"Correlated incident {incident_code}", "duration_seconds": 600},
            severity="CRITICAL",
            status="AWAITING_DECISION",
            execution_result="Pending analyst review in Response Center",
        )
        db.add(action)
        db.commit()

        return incident
