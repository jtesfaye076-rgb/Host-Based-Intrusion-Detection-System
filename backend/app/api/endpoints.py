from datetime import datetime, timezone, timedelta
from typing import List, Optional
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy.orm import Session

from backend.app.database import get_db
from backend.app.config import settings, DeploymentMode
from backend.app.models.endpoint import Endpoint
from backend.app.models.telemetry import TelemetryRecord
from backend.app.models.baseline import EndpointBaseline
from backend.app.models.inventory import InstalledSoftware

router = APIRouter(prefix="/api/endpoints", tags=["Endpoints"])

class EndpointSummary(BaseModel):
    id: str
    hostname: str
    ip_address: str
    mac_address: Optional[str]
    os_name: str
    os_version: str
    os_architecture: str
    agent_version: str
    status: str
    is_isolated: bool
    is_local_endpoint: bool = False
    firewall_enabled: bool
    defender_enabled: bool
    active_user: Optional[str]
    uptime_seconds: int
    last_heartbeat: str
    registered_at: str
    cpu_percent: Optional[float] = 0.0
    ram_percent: Optional[float] = 0.0
    disk_percent: Optional[float] = 0.0

@router.get("", response_model=List[EndpointSummary])
def list_endpoints(db: Session = Depends(get_db)):
    if settings.DEPLOYMENT_MODE == DeploymentMode.STANDALONE:
        endpoints = db.query(Endpoint).filter_by(id=settings.LOCAL_ENDPOINT_ID).all()
        # If local endpoint record not created yet, initialize it
        if not endpoints:
            import psutil, platform
            vmem = psutil.virtual_memory()
            disk = psutil.disk_usage("C:\\") if platform.system() == "Windows" else psutil.disk_usage("/")
            ep = Endpoint(
                id=settings.LOCAL_ENDPOINT_ID,
                hostname=settings.LOCAL_HOSTNAME,
                ip_address="127.0.0.1",
                os_name=platform.system(),
                os_version=f"{platform.release()} (Build {platform.version()})",
                os_architecture=platform.machine(),
                agent_version="1.0.0",
                cpu_cores=psutil.cpu_count(logical=True) or 4,
                total_ram_bytes=vmem.total,
                total_disk_bytes=disk.total,
                status="ONLINE",
                last_heartbeat=datetime.now(timezone.utc),
            )
            db.add(ep)
            db.commit()
            endpoints = [ep]
    else:
        endpoints = db.query(Endpoint).all()

    now = datetime.now(timezone.utc)
    res = []

    for ep in endpoints:
        # Check liveness watchdog threshold
        if ep.last_heartbeat:
            hb = ep.last_heartbeat if ep.last_heartbeat.tzinfo else ep.last_heartbeat.replace(tzinfo=timezone.utc)
            diff_sec = (now - hb).total_seconds()
        else:
            diff_sec = 999
        status = "ONLINE" if diff_sec <= settings.AGENT_OFFLINE_THRESHOLD_SECONDS else "OFFLINE"
        if ep.is_isolated:
            status = "ISOLATED"

        is_local = (ep.id == settings.LOCAL_ENDPOINT_ID)

        # Latest telemetry
        latest_tel = (
            db.query(TelemetryRecord)
            .filter_by(endpoint_id=ep.id)
            .order_by(TelemetryRecord.timestamp.desc())
            .first()
        )

        res.append({
            "id": ep.id,
            "hostname": ep.hostname,
            "ip_address": ep.ip_address,
            "mac_address": ep.mac_address,
            "os_name": ep.os_name,
            "os_version": ep.os_version,
            "os_architecture": ep.os_architecture,
            "agent_version": ep.agent_version,
            "status": status,
            "is_isolated": ep.is_isolated,
            "is_local_endpoint": is_local,
            "firewall_enabled": ep.firewall_enabled,
            "defender_enabled": ep.defender_enabled,
            "active_user": ep.active_user,
            "uptime_seconds": ep.uptime_seconds,
            "last_heartbeat": ep.last_heartbeat.isoformat() if ep.last_heartbeat else "",
            "registered_at": ep.registered_at.isoformat() if ep.registered_at else "",
            "cpu_percent": latest_tel.cpu_percent if latest_tel else 0.0,
            "ram_percent": latest_tel.ram_percent if latest_tel else 0.0,
            "disk_percent": latest_tel.disk_percent if latest_tel else 0.0,
        })
    return res

@router.get("/{endpoint_id}")
def get_endpoint_detail(endpoint_id: str, db: Session = Depends(get_db)):
    ep = db.query(Endpoint).filter_by(id=endpoint_id).first()
    if not ep:
        raise HTTPException(status_code=404, detail="Endpoint not found")

    latest_telemetry = (
        db.query(TelemetryRecord)
        .filter_by(endpoint_id=endpoint_id)
        .order_by(TelemetryRecord.timestamp.desc())
        .limit(20)
        .all()
    )

    baselines = db.query(EndpointBaseline).filter_by(endpoint_id=endpoint_id).all()

    return {
        "endpoint": {
            "id": ep.id,
            "hostname": ep.hostname,
            "ip_address": ep.ip_address,
            "mac_address": ep.mac_address,
            "os_name": ep.os_name,
            "os_version": ep.os_version,
            "cpu_cores": ep.cpu_cores,
            "total_ram_bytes": ep.total_ram_bytes,
            "total_disk_bytes": ep.total_disk_bytes,
            "status": ep.status,
            "is_isolated": ep.is_isolated,
            "firewall_enabled": ep.firewall_enabled,
            "defender_enabled": ep.defender_enabled,
            "active_user": ep.active_user,
            "uptime_seconds": ep.uptime_seconds,
            "last_heartbeat": ep.last_heartbeat.isoformat() if ep.last_heartbeat else "",
            "installed_software_count": db.query(InstalledSoftware).filter_by(endpoint_id=ep.id, is_active=True).count(),
        },
        "recent_telemetry": [
            {
                "timestamp": t.timestamp.isoformat(),
                "cpu_percent": t.cpu_percent,
                "ram_percent": t.ram_percent,
                "disk_percent": t.disk_percent,
                "process_count": t.process_count,
                "socket_count": t.network_socket_count,
            }
            for t in reversed(latest_telemetry)
        ],
        "baselines": [
            {
                "metric_name": b.metric_name,
                "mean": b.mean,
                "std_dev": b.std_dev,
                "sample_count": b.sample_count,
                "min_value": b.min_value,
                "max_value": b.max_value,
                "last_updated": b.last_updated.isoformat() if b.last_updated else "",
            }
            for b in baselines
        ],
    }

@router.post("/{endpoint_id}/isolate")
def toggle_endpoint_isolation(endpoint_id: str, db: Session = Depends(get_db)):
    ep = db.query(Endpoint).filter_by(id=endpoint_id).first()
    if not ep:
        raise HTTPException(status_code=404, detail="Endpoint not found")

    ep.is_isolated = not ep.is_isolated
    ep.status = "ISOLATED" if ep.is_isolated else "ONLINE"
    db.commit()
    return {"endpoint_id": endpoint_id, "is_isolated": ep.is_isolated, "status": ep.status}
