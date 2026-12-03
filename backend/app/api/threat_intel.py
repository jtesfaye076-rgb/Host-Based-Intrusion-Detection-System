"""
Threat Intelligence & Signature Management REST API.
Exposes endpoints for querying known threat hashes, YARA rule definitions,
automated MalwareBazaar synchronization, and air-gapped signature bundle export/import.
"""
from typing import Optional, List, Dict, Any
from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel
from sqlalchemy.orm import Session
from sqlalchemy import desc

from backend.app.database import get_db
from backend.app.models.threat_intel import ThreatIntelHash, YaraRule, SignatureMetadata
from backend.app.engine.threat_intel import ThreatIntelEngine

router = APIRouter(prefix="/api/threat-intel", tags=["Threat Intelligence & Signatures"])

# -------------------------------------------------------------
# Request & Response Schemas
# -------------------------------------------------------------

class AddHashRequest(BaseModel):
    sha256_hash: str
    malware_name: str
    threat_type: str = "custom"
    severity: str = "HIGH"
    tags: List[str] = []

class CheckHashRequest(BaseModel):
    sha256_hash: str

class AddYaraRuleRequest(BaseModel):
    rule_name: str
    category: str = "custom"
    rule_content: str
    description: Optional[str] = None

class ExportBundleRequest(BaseModel):
    version: str = "1.1.0"
    description: Optional[str] = "Air-gapped signature bundle export"

class ImportBundleRequest(BaseModel):
    bundle: Dict[str, Any]

class ScanContentRequest(BaseModel):
    content: str
    file_name: Optional[str] = "inspect.bin"

# -------------------------------------------------------------
# Routes
# -------------------------------------------------------------

@router.get("/status")
def get_signature_status(db: Session = Depends(get_db)):
    """Returns signature version, total hash count, and YARA engine operational health."""
    return ThreatIntelEngine.get_status(db)

@router.get("/hashes")
def list_hashes(
    query: Optional[str] = None,
    limit: int = Query(50, le=200),
    db: Session = Depends(get_db)
):
    q = db.query(ThreatIntelHash)
    if query:
        q = q.filter(ThreatIntelHash.sha256_hash.contains(query.lower()) | ThreatIntelHash.malware_name.contains(query))
    hashes = q.order_by(desc(ThreatIntelHash.first_seen)).limit(limit).all()
    return [
        {
            "id": h.id,
            "sha256_hash": h.sha256_hash,
            "malware_name": h.malware_name,
            "threat_type": h.threat_type,
            "source": h.source,
            "severity": h.severity,
            "tags": h.tags or [],
            "first_seen": h.first_seen.isoformat(),
        }
        for h in hashes
    ]

@router.post("/hashes")
def add_hash(req: AddHashRequest, db: Session = Depends(get_db)):
    sha = req.sha256_hash.strip().lower()
    existing = db.query(ThreatIntelHash).filter_by(sha256_hash=sha).first()
    if existing:
        raise HTTPException(status_code=400, detail="Hash already registered")

    item = ThreatIntelHash(
        sha256_hash=sha,
        malware_name=req.malware_name,
        threat_type=req.threat_type,
        source="CUSTOM",
        severity=req.severity,
        tags=req.tags,
    )
    db.add(item)
    db.commit()
    return {"message": "Threat hash registered", "sha256": item.sha256_hash}

@router.post("/check-hash")
def check_single_hash(req: CheckHashRequest, db: Session = Depends(get_db)):
    """Verifies whether a given SHA-256 hash matches the threat intel database."""
    sha = req.sha256_hash.strip().lower()
    threat = ThreatIntelEngine.check_hash(db, sha)
    if threat:
        return {
            "matched": True,
            "sha256_hash": threat.sha256_hash,
            "malware_name": threat.malware_name,
            "threat_type": threat.threat_type,
            "severity": threat.severity,
            "source": threat.source,
            "tags": threat.tags or [],
        }
    return {"matched": False, "sha256_hash": sha}

@router.post("/sync")
def trigger_sync(db: Session = Depends(get_db)):
    """Triggers an automated sync of recent malware hashes from MalwareBazaar API."""
    synced = ThreatIntelEngine.sync_malwarebazaar(db, limit=50)
    return {"message": f"Successfully synchronized {synced} new hashes from MalwareBazaar"}

@router.get("/yara")
def list_yara_rules(db: Session = Depends(get_db)):
    rules = db.query(YaraRule).all()
    return [
        {
            "id": r.id,
            "rule_name": r.rule_name,
            "category": r.category,
            "rule_content": r.rule_content,
            "is_active": r.is_active,
            "author": r.author,
            "description": r.description,
            "created_at": r.created_at.isoformat(),
        }
        for r in rules
    ]

@router.post("/yara")
def add_yara_rule(req: AddYaraRuleRequest, db: Session = Depends(get_db)):
    existing = db.query(YaraRule).filter_by(rule_name=req.rule_name).first()
    if existing:
        raise HTTPException(status_code=400, detail="YARA rule with this name already exists")

    rule = YaraRule(
        rule_name=req.rule_name,
        category=req.category,
        rule_content=req.rule_content,
        description=req.description,
        author="SOC-Analyst",
        is_active=True,
    )
    db.add(rule)
    db.commit()
    ThreatIntelEngine.compile_active_rules(db)
    return {"message": "YARA rule created and compiled", "rule_name": rule.rule_name}

@router.post("/scan-content")
def scan_content(req: ScanContentRequest, db: Session = Depends(get_db)):
    """Scans content against active YARA signatures and returns detection results."""
    data = req.content.encode("utf-8")
    is_malicious, threat_name, matches, sev = ThreatIntelEngine.scan_file_bytes(db, data, req.file_name or "")
    return {
        "is_malicious": is_malicious,
        "threat_name": threat_name,
        "matched_rules": matches,
        "severity": sev,
    }

@router.post("/bundle/export")
def export_bundle(req: ExportBundleRequest, db: Session = Depends(get_db)):
    """Generates an air-gapped signature bundle with checksum verification."""
    bundle = ThreatIntelEngine.export_bundle(db, req.version, req.description or "")
    return bundle

@router.post("/bundle/import")
def import_bundle(req: ImportBundleRequest, db: Session = Depends(get_db)):
    """Imports and validates an air-gapped signature bundle."""
    try:
        res = ThreatIntelEngine.import_bundle(db, req.bundle)
        return res
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Bundle import error: {str(e)}")
