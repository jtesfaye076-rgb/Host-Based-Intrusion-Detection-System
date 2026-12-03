from typing import Optional, List
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session
from sqlalchemy import desc

from backend.app.database import get_db
from backend.app.models.fim import FIMRecord
from backend.app.control.manager import ControlManager

router = APIRouter(prefix="/api/fim", tags=["FIM"])

@router.get("")
def list_fim_records(
    endpoint_id: Optional[str] = None,
    change_type: Optional[str] = None,
    limit: int = Query(50, le=200),
    db: Session = Depends(get_db)
):
    q = db.query(FIMRecord)
    if endpoint_id:
        q = q.filter(FIMRecord.endpoint_id == endpoint_id)
    if change_type:
        q = q.filter(FIMRecord.change_type == change_type.upper())

    records = q.order_by(desc(FIMRecord.timestamp)).limit(limit).all()
    return [
        {
            "id": r.id,
            "endpoint_id": r.endpoint_id,
            "timestamp": r.timestamp.isoformat(),
            "file_path": r.file_path,
            "change_type": r.change_type,
            "sha256": r.sha256_hash,
            "previous_sha256": r.previous_sha256_hash,
            "baseline_sha256": r.baseline_sha256_hash,
            "file_size_bytes": r.file_size_bytes,
            "is_quarantined": r.is_quarantined,
            "quarantine_path": r.quarantine_path,
            "is_restored": r.is_restored,
            "has_diff": bool(r.unified_diff),
        }
        for r in records
    ]

@router.get("/{fim_id}/diff")
def get_fim_diff(fim_id: int, db: Session = Depends(get_db)):
    r = db.query(FIMRecord).filter_by(id=fim_id).first()
    if not r:
        raise HTTPException(status_code=404, detail="FIM record not found")
    return {
        "id": r.id,
        "file_path": r.file_path,
        "change_type": r.change_type,
        "diff": r.unified_diff or "No text diff available (binary file or file deletion).",
    }

@router.post("/{fim_id}/restore")
async def trigger_restore(fim_id: int, db: Session = Depends(get_db)):
    r = db.query(FIMRecord).filter_by(id=fim_id).first()
    if not r:
        raise HTTPException(status_code=404, detail="FIM record not found")

    cmd = await ControlManager.dispatch_command(
        endpoint_id=r.endpoint_id,
        command_type="RESTORE_FILE",
        parameters={"file_path": r.file_path},
        issued_by="SOC_ANALYST",
    )
    r.is_restored = True
    db.commit()
    return {"message": "Restore command dispatched", "command_status": cmd.status, "output": cmd.output_payload}

@router.post("/{fim_id}/quarantine")
async def trigger_quarantine(fim_id: int, db: Session = Depends(get_db)):
    r = db.query(FIMRecord).filter_by(id=fim_id).first()
    if not r:
        raise HTTPException(status_code=404, detail="FIM record not found")

    cmd = await ControlManager.dispatch_command(
        endpoint_id=r.endpoint_id,
        command_type="QUARANTINE_FILE",
        parameters={"file_path": r.file_path},
        issued_by="SOC_ANALYST",
    )
    r.is_quarantined = True
    db.commit()
    return {"message": "Quarantine command dispatched", "command_status": cmd.status, "output": cmd.output_payload}
