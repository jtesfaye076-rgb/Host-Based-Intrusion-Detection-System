"""
Installed Software & Application Inventory REST API.
Provides endpoints to search, filter, and inspect genuine installed applications,
vendors, versions, and architectures discovered on monitored endpoints.
"""
from typing import List, Optional, Dict, Any
from datetime import datetime, timezone
from fastapi import APIRouter, Depends, Query, HTTPException
from pydantic import BaseModel
from sqlalchemy.orm import Session
from sqlalchemy import desc, or_

from backend.app.database import get_db
from backend.app.config import settings
from backend.app.models.inventory import InstalledSoftware
from backend.app.models.endpoint import Endpoint
from backend.app.engine.local_collector import local_collector
from backend.app.engine.queue import event_queue

router = APIRouter(prefix="/api/inventory", tags=["Software & Hardware Inventory"])

# -------------------------------------------------------------
# Schemas
# -------------------------------------------------------------

class SoftwareItemResponse(BaseModel):
    id: int
    endpoint_id: str
    name: str
    version: str
    vendor: Optional[str]
    install_date: Optional[str]
    install_location: Optional[str]
    architecture: str
    first_detected: str
    last_detected: str
    is_active: bool

class SoftwareInventoryListResponse(BaseModel):
    total_count: int
    active_count: int
    items: List[SoftwareItemResponse]

# -------------------------------------------------------------
# Routes
# -------------------------------------------------------------

@router.get("/software", response_model=SoftwareInventoryListResponse)
def get_installed_software(
    endpoint_id: Optional[str] = Query(None, description="Filter by endpoint ID"),
    q: Optional[str] = Query(None, description="Search term across name and vendor"),
    is_active: Optional[bool] = Query(None, description="Filter by active status"),
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
):
    """Returns installed software inventory across endpoints with filtering and search."""
    query = db.query(InstalledSoftware)

    if endpoint_id:
        query = query.filter(InstalledSoftware.endpoint_id == endpoint_id)

    if is_active is not None:
        query = query.filter(InstalledSoftware.is_active == is_active)

    if q:
        search_filter = or_(
            InstalledSoftware.name.ilike(f"%{q}%"),
            InstalledSoftware.vendor.ilike(f"%{q}%")
        )
        query = query.filter(search_filter)

    total_count = query.count()
    active_count = query.filter(InstalledSoftware.is_active == True).count()

    records = (
        query.order_by(InstalledSoftware.name.asc())
        .offset(offset)
        .limit(limit)
        .all()
    )

    items = [
        SoftwareItemResponse(
            id=r.id,
            endpoint_id=r.endpoint_id,
            name=r.name,
            version=r.version or "",
            vendor=r.vendor or "",
            install_date=r.install_date or "",
            install_location=r.install_location or "",
            architecture=r.architecture or "x64",
            first_detected=r.first_detected.isoformat() if r.first_detected else "",
            last_detected=r.last_detected.isoformat() if r.last_detected else "",
            is_active=r.is_active,
        )
        for r in records
    ]

    return SoftwareInventoryListResponse(
        total_count=total_count,
        active_count=active_count,
        items=items,
    )

@router.post("/scan")
async def trigger_software_scan(
    endpoint_id: Optional[str] = None,
    db: Session = Depends(get_db),
):
    """Triggers an immediate software inventory scan on the local host."""
    target_id = endpoint_id or settings.LOCAL_ENDPOINT_ID
    
    # If scanning local endpoint
    if target_id == settings.LOCAL_ENDPOINT_ID:
        items = local_collector.software.collect_installed_software()
        await event_queue.put("software_inventory", {
            "endpoint_id": target_id,
            "software": items,
        })
        return {
            "status": "SCAN_TRIGGERED",
            "endpoint_id": target_id,
            "discovered_apps_count": len(items),
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
    else:
        # Remote agent: would enqueue command to control channel
        return {
            "status": "COMMAND_DISPATCHED",
            "endpoint_id": target_id,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
