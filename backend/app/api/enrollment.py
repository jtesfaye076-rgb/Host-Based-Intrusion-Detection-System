"""
Authenticated Agent Enrollment and Lifecycle REST API.
Enables secure remote agent onboarding, PKI certificate issuance,
and endpoint decommissioning with certificate revocation.
"""
from datetime import datetime, timezone
from typing import Optional, Dict, Any
from fastapi import APIRouter, Depends, HTTPException, Header
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from backend.app.config import settings
from backend.app.database import get_db
from backend.app.models.endpoint import Endpoint
from backend.app.models.audit import AuditLog
from backend.app.control.pki import PKIManager
from backend.app.control.manager import ControlManager

router = APIRouter(prefix="/api/enrollment", tags=["Agent Enrollment & PKI"])

class EnrollmentRequest(BaseModel):
    enrollment_token: str = Field(..., description="Pre-shared enrollment authorization secret")
    hostname: str
    ip_address: Optional[str] = "127.0.0.1"
    mac_address: Optional[str] = None
    os_name: str = "Windows"
    os_version: str = ""
    os_architecture: str = "x64"
    agent_version: str = "1.0.0"
    cpu_cores: int = 4
    total_ram_bytes: int = 0
    total_disk_bytes: int = 0

class EnrollmentResponse(BaseModel):
    enrolled: bool
    endpoint_id: str
    hostname: str
    ca_certificate_pem: str
    agent_certificate_pem: str
    agent_private_key_pem: str
    assigned_policy: str
    enrolled_at: str
    message: str

class DecommissionRequest(BaseModel):
    reason: str = "Decommissioned by SOC Security Administrator"

@router.post("/enroll", response_model=EnrollmentResponse)
def enroll_remote_agent(req: EnrollmentRequest, db: Session = Depends(get_db)):
    """
    Authenticated enrollment endpoint for remote agents.
    Validates enrollment token, assigns a unique endpoint identity, generates a signed
    X.509 client certificate for mutual TLS, and records the endpoint in the database.
    """
    if req.enrollment_token != settings.ENROLLMENT_TOKEN:
        # Audit failed enrollment attempt
        audit_entry = AuditLog(
            actor_username=f"ANONYMOUS_AGENT_{req.hostname}",
            action="AGENT_ENROLLMENT_REJECTED",
            resource_type="ENDPOINT",
            resource_id=req.hostname,
            details={"ip": req.ip_address, "reason": "Invalid enrollment secret token"},
        )
        db.add(audit_entry)
        db.commit()
        raise HTTPException(status_code=403, detail="Invalid enrollment token. Authentication denied.")

    # Generate unique endpoint ID: EP-<HOSTNAME>-<SHORT_HEX>
    import uuid
    endpoint_id = f"EP-{req.hostname.upper()}-{uuid.uuid4().hex[:6].upper()}"

    # Verify Root CA exists
    if not (settings.CA_CERT_PATH.exists() and (settings.CERT_DIR / "ca.key").exists()):
        # Auto-initialize Root CA if not present
        PKIManager.generate_ca(settings.CA_CERT_PATH, settings.CERT_DIR / "ca.key")

    ca_cert_bytes = settings.CA_CERT_PATH.read_bytes()
    ca_key_path = settings.CERT_DIR / "ca.key"

    # Issue signed client certificate
    agent_cert_bytes, agent_key_bytes = PKIManager.generate_agent_cert(
        ca_cert_path=settings.CA_CERT_PATH,
        ca_key_path=ca_key_path,
        endpoint_id=endpoint_id,
    )

    now = datetime.now(timezone.utc)

    # Register endpoint in database
    ep = db.query(Endpoint).filter_by(id=endpoint_id).first()
    if not ep:
        ep = Endpoint(
            id=endpoint_id,
            hostname=req.hostname,
            ip_address=req.ip_address or "127.0.0.1",
            mac_address=req.mac_address,
            os_name=req.os_name,
            os_version=req.os_version,
            os_architecture=req.os_architecture,
            agent_version=req.agent_version,
            cpu_cores=req.cpu_cores,
            total_ram_bytes=req.total_ram_bytes,
            total_disk_bytes=req.total_disk_bytes,
            status="ONLINE",
            registered_at=now,
            last_heartbeat=now,
        )
        db.add(ep)
    else:
        ep.status = "ONLINE"
        ep.last_heartbeat = now

    # Audit log entry
    audit = AuditLog(
        actor_username="SYSTEM_ENROLLMENT_SERVICE",
        action="AGENT_ENROLLED",
        resource_type="ENDPOINT",
        resource_id=endpoint_id,
        details={
            "hostname": req.hostname,
            "ip": req.ip_address,
            "os": req.os_name,
            "cert_subject": endpoint_id,
        },
    )
    db.add(audit)
    db.commit()

    print(f"[+] Remote Endpoint Enrolled: {req.hostname} ({endpoint_id}) - mTLS Client Certificate Issued.")

    return {
        "enrolled": True,
        "endpoint_id": endpoint_id,
        "hostname": req.hostname,
        "ca_certificate_pem": ca_cert_bytes.decode("utf-8"),
        "agent_certificate_pem": agent_cert_bytes.decode("utf-8"),
        "agent_private_key_pem": agent_key_bytes.decode("utf-8"),
        "assigned_policy": "DEFAULT_ENTERPRISE_POLICY",
        "enrolled_at": now.isoformat(),
        "message": "Endpoint successfully enrolled. Mutual TLS certificates issued.",
    }

@router.post("/decommission/{endpoint_id}")
def decommission_endpoint(
    endpoint_id: str,
    req: DecommissionRequest = None,
    db: Session = Depends(get_db),
):
    """
    Decommissions a remote endpoint:
    Revokes its certificate, closes its active control channel, marks it DECOMMISSIONED in the DB,
    and logs an audit entry.
    """
    ep = db.query(Endpoint).filter_by(id=endpoint_id).first()
    if not ep:
        raise HTTPException(status_code=404, detail="Endpoint not found")

    # 1. Mark in database
    ep.status = "DECOMMISSIONED"
    ep.is_isolated = True

    # 2. Revoke certificate
    PKIManager.revoke_endpoint(endpoint_id)

    # 3. Disconnect active control channel if open
    ControlManager.unregister_endpoint_channel(endpoint_id)

    # 4. Audit Log
    reason = req.reason if req else "Administrator action"
    audit = AuditLog(
        actor_username="SOC_ADMINISTRATOR",
        action="AGENT_DECOMMISSIONED",
        resource_type="ENDPOINT",
        resource_id=endpoint_id,
        details={"reason": reason, "revoked_at": datetime.now(timezone.utc).isoformat()},
    )
    db.add(audit)
    db.commit()

    print(f"[!] Endpoint Decommissioned & Revoked: {ep.hostname} ({endpoint_id})")

    return {
        "endpoint_id": endpoint_id,
        "status": "DECOMMISSIONED",
        "certificate_revoked": True,
        "message": f"Endpoint {endpoint_id} has been decommissioned and its certificate revoked.",
    }
