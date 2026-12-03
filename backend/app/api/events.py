from typing import Optional, List
from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session
from sqlalchemy import desc

from backend.app.database import get_db
from backend.app.models.win_events import WindowsEventRecord
from backend.app.models.monitoring import (
    ProcessEventRecord, NetworkEventRecord, RegistryEventRecord, USBEventRecord
)

router = APIRouter(prefix="/api/events", tags=["Events"])

@router.get("/windows")
def get_windows_events(
    endpoint_id: Optional[str] = None,
    channel: Optional[str] = None,
    event_id: Optional[int] = None,
    limit: int = Query(50, le=200),
    db: Session = Depends(get_db)
):
    q = db.query(WindowsEventRecord)
    if endpoint_id:
        q = q.filter(WindowsEventRecord.endpoint_id == endpoint_id)
    if channel:
        q = q.filter(WindowsEventRecord.channel == channel)
    if event_id:
        q = q.filter(WindowsEventRecord.event_id == event_id)

    records = q.order_by(desc(WindowsEventRecord.time_generated)).limit(limit).all()
    return [
        {
            "id": r.id,
            "endpoint_id": r.endpoint_id,
            "channel": r.channel,
            "event_id": r.event_id,
            "record_id": r.record_id,
            "provider_name": r.provider_name,
            "time_generated": r.time_generated.isoformat(),
            "level": r.level,
            "message": r.message,
            "event_data": r.event_data,
        }
        for r in records
    ]

@router.get("/processes")
def get_process_events(
    endpoint_id: Optional[str] = None,
    limit: int = Query(50, le=200),
    db: Session = Depends(get_db)
):
    q = db.query(ProcessEventRecord)
    if endpoint_id:
        q = q.filter(ProcessEventRecord.endpoint_id == endpoint_id)
    records = q.order_by(desc(ProcessEventRecord.timestamp)).limit(limit).all()
    return [
        {
            "id": r.id,
            "endpoint_id": r.endpoint_id,
            "timestamp": r.timestamp.isoformat(),
            "event_type": r.event_type,
            "pid": r.pid,
            "ppid": r.ppid,
            "process_name": r.process_name,
            "executable_path": r.executable_path,
            "command_line": r.command_line,
            "username": r.username,
            "sha256": r.sha256_hash,
        }
        for r in records
    ]

@router.get("/network")
def get_network_events(
    endpoint_id: Optional[str] = None,
    limit: int = Query(50, le=200),
    db: Session = Depends(get_db)
):
    q = db.query(NetworkEventRecord)
    if endpoint_id:
        q = q.filter(NetworkEventRecord.endpoint_id == endpoint_id)
    records = q.order_by(desc(NetworkEventRecord.timestamp)).limit(limit).all()
    return [
        {
            "id": r.id,
            "endpoint_id": r.endpoint_id,
            "timestamp": r.timestamp.isoformat(),
            "protocol": r.protocol,
            "local_address": f"{r.local_address}:{r.local_port}",
            "remote_address": f"{r.remote_address}:{r.remote_port}",
            "pid": r.pid,
            "process_name": r.process_name,
            "state": r.connection_state,
        }
        for r in records
    ]

@router.get("/registry")
def get_registry_events(
    endpoint_id: Optional[str] = None,
    limit: int = Query(50, le=200),
    db: Session = Depends(get_db)
):
    q = db.query(RegistryEventRecord)
    if endpoint_id:
        q = q.filter(RegistryEventRecord.endpoint_id == endpoint_id)
    records = q.order_by(desc(RegistryEventRecord.timestamp)).limit(limit).all()
    return [
        {
            "id": r.id,
            "endpoint_id": r.endpoint_id,
            "timestamp": r.timestamp.isoformat(),
            "hive": r.hive,
            "key_path": r.key_path,
            "value_name": r.value_name,
            "value_data": r.value_data,
            "change_type": r.change_type,
        }
        for r in records
    ]

@router.get("/usb")
def get_usb_events(
    endpoint_id: Optional[str] = None,
    limit: int = Query(50, le=200),
    db: Session = Depends(get_db)
):
    q = db.query(USBEventRecord)
    if endpoint_id:
        q = q.filter(USBEventRecord.endpoint_id == endpoint_id)
    records = q.order_by(desc(USBEventRecord.timestamp)).limit(limit).all()
    return [
        {
            "id": r.id,
            "endpoint_id": r.endpoint_id,
            "timestamp": r.timestamp.isoformat(),
            "action": r.action,
            "device_id": r.device_id,
            "description": r.description,
            "serial_number": r.serial_number,
        }
        for r in records
    ]
