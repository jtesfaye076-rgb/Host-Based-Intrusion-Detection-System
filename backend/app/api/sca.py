"""
Security Configuration Assessment (SCA), Vulnerability (CVE), & Rootkit Auditing REST API.
Exposes endpoints for CIS compliance auditing, CVE correlation from software inventory,
and kernel driver / hidden process rootkit checks.
"""
from typing import Optional, List, Dict, Any
from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel
from sqlalchemy.orm import Session
from sqlalchemy import desc

from backend.app.database import get_db
from backend.app.config import settings
from backend.app.models.sca import SCAScanRecord, VulnerabilityRecord
from backend.app.engine.sca import SCAEngine
from backend.app.engine.vulnerability import VulnerabilityEngine
from agent.collectors.rootkit import rootkit_auditor

router = APIRouter(prefix="/api/sca", tags=["Security Configuration Assessment & Rootkit Auditing"])

# -------------------------------------------------------------
# Schemas
# -------------------------------------------------------------

class SCAScanResponse(BaseModel):
    id: int
    endpoint_id: str
    policy_name: str
    scan_timestamp: str
    score_percent: int
    score: int
    passed_count: int
    passed: int
    failed_count: int
    failed: int
    total_checks: int
    total: int
    checks: List[Dict[str, Any]]

class VulnerabilityItem(BaseModel):
    id: int
    endpoint_id: str
    software_name: str
    installed_version: str
    cve_id: str
    severity: str
    cvss_score: float
    description: str
    remediation: str
    discovered_at: str

# -------------------------------------------------------------
# Routes
# -------------------------------------------------------------

@router.get("/compliance", response_model=SCAScanResponse)
def get_compliance_report(
    endpoint_id: Optional[str] = Query(None, description="Endpoint ID"),
    db: Session = Depends(get_db)
):
    """Returns the latest CIS Windows Compliance report for the endpoint."""
    target_id = endpoint_id or settings.LOCAL_ENDPOINT_ID
    latest = (
        db.query(SCAScanRecord)
        .filter_by(endpoint_id=target_id)
        .order_by(desc(SCAScanRecord.scan_timestamp))
        .first()
    )
    if not latest:
        # Run initial scan if none exists
        latest = SCAEngine.evaluate_host(db, target_id)

    return SCAScanResponse(
        id=latest.id,
        endpoint_id=latest.endpoint_id,
        policy_name=latest.policy_name,
        scan_timestamp=latest.scan_timestamp.isoformat(),
        score_percent=latest.score_percent,
        score=latest.score_percent,
        passed_count=latest.passed_count,
        passed=latest.passed_count,
        failed_count=latest.failed_count,
        failed=latest.failed_count,
        total_checks=latest.total_checks,
        total=latest.total_checks,
        checks=latest.checks or [],
    )

@router.post("/scan", response_model=SCAScanResponse)
def trigger_compliance_scan(
    endpoint_id: Optional[str] = None,
    db: Session = Depends(get_db)
):
    """Triggers an on-demand CIS compliance scan on the endpoint."""
    target_id = endpoint_id or settings.LOCAL_ENDPOINT_ID
    record = SCAEngine.evaluate_host(db, target_id)
    return SCAScanResponse(
        id=record.id,
        endpoint_id=record.endpoint_id,
        policy_name=record.policy_name,
        scan_timestamp=record.scan_timestamp.isoformat(),
        score_percent=record.score_percent,
        score=record.score_percent,
        passed_count=record.passed_count,
        passed=record.passed_count,
        failed_count=record.failed_count,
        failed=record.failed_count,
        total_checks=record.total_checks,
        total=record.total_checks,
        checks=record.checks or [],
    )

@router.get("/vulnerabilities", response_model=List[VulnerabilityItem])
def list_vulnerabilities(
    endpoint_id: Optional[str] = Query(None, description="Endpoint ID"),
    db: Session = Depends(get_db)
):
    """Lists correlated CVE vulnerabilities discovered from installed software inventory."""
    target_id = endpoint_id or settings.LOCAL_ENDPOINT_ID
    vulnerabilities = (
        db.query(VulnerabilityRecord)
        .filter_by(endpoint_id=target_id, is_resolved=False)
        .order_by(desc(VulnerabilityRecord.cvss_score))
        .all()
    )
    return [
        VulnerabilityItem(
            id=v.id,
            endpoint_id=v.endpoint_id,
            software_name=v.software_name,
            installed_version=v.installed_version or "",
            cve_id=v.cve_id,
            severity=v.severity,
            cvss_score=v.cvss_score,
            description=v.description,
            remediation=v.remediation,
            discovered_at=v.discovered_at.isoformat(),
        )
        for v in vulnerabilities
    ]

@router.post("/vulnerabilities/correlate")
def correlate_vulnerabilities(
    endpoint_id: Optional[str] = None,
    db: Session = Depends(get_db)
):
    """Runs CVE correlation against active software inventory for the endpoint."""
    target_id = endpoint_id or settings.LOCAL_ENDPOINT_ID
    detected = VulnerabilityEngine.correlate_software_vulnerabilities(db, target_id)
    return {
        "endpoint_id": target_id,
        "vulnerabilities_detected_count": len(detected),
        "status": "COMPLETED",
    }

@router.get("/rootkit")
def get_rootkit_audit():
    """Performs kernel driver audit and process stealth detection."""
    driver_report = rootkit_auditor.audit_drivers()
    proc_report = rootkit_auditor.check_hidden_processes()
    return {
        "kernel_drivers": driver_report,
        "process_stealth": proc_report,
        "audited_drivers": driver_report.get("drivers", []),
        "vulnerable_drivers_detected": driver_report.get("vulnerable_drivers", []),
        "hidden_processes": proc_report.get("hidden_processes", []),
    }
