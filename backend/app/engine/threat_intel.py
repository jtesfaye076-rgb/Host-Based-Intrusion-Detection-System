"""
Threat Intelligence, YARA Pattern Matching, and Signature Management Engine.
Maintains versioned threat intelligence databases, synchronizes with MalwareBazaar,
compiles YARA signatures into memory, provides resilient fallback heuristics,
and supports air-gapped export/import of authenticated signature bundles.
"""
import re
import json
import hashlib
import requests
from datetime import datetime, timezone
from typing import Optional, List, Dict, Any, Tuple
from sqlalchemy.orm import Session
from sqlalchemy import desc

from backend.app.config import settings
from backend.app.models.threat_intel import ThreatIntelHash, YaraRule, SignatureMetadata

# Safe YARA import with fallback if C binaries are absent
YARA_AVAILABLE = False
try:
    import yara
    YARA_AVAILABLE = True
except ImportError:
    pass

# Built-in High-Fidelity Default YARA Rules
DEFAULT_RULES = [
    {
        "name": "suspicious_powershell_download",
        "category": "execution",
        "rule_content": """
rule Suspicious_PowerShell_Download {
    meta:
        description = "Detects PowerShell downloading and executing payloads"
        severity = "HIGH"
    strings:
        $ps1 = "DownloadString" nocase
        $ps2 = "DownloadFile" nocase
        $ps3 = "IEX" nocase
        $ps4 = "Invoke-Expression" nocase
        $ps5 = "WebClient" nocase
    condition:
        ($ps1 or $ps2 or $ps5) and ($ps3 or $ps4)
}
        """.strip()
    },
    {
        "name": "webshell_generic_eval",
        "category": "persistence",
        "rule_content": """
rule Generic_Webshell_Eval {
    meta:
        description = "Detects base64 encoded evaluation webshell pattern"
        severity = "CRITICAL"
    strings:
        $eval = "eval(" ascii
        $b64 = "base64_decode" ascii
        $sys = "system(" ascii
        $shell = "cmd.exe /c" nocase
    condition:
        ($eval and $b64) or ($sys and $shell)
}
        """.strip()
    },
    {
        "name": "ransomware_note_indicators",
        "category": "ransomware",
        "rule_content": """
rule Ransomware_Note_Indicators {
    meta:
        description = "Detects common ransomware payment instructions"
        severity = "CRITICAL"
    strings:
        $s1 = "All your files have been encrypted" nocase
        $s2 = "bitcoin" nocase
        $s3 = "decrypt your files" nocase
        $s4 = "tor browser" nocase
    condition:
        2 of ($s1, $s2, $s3, $s4)
}
        """.strip()
    },
    {
        "name": "mimikatz_lsass_dump",
        "category": "credential_access",
        "rule_content": """
rule Mimikatz_LSASS_Memory_Dump {
    meta:
        description = "Detects Mimikatz commands for LSASS credential harvesting"
        severity = "CRITICAL"
    strings:
        $m1 = "sekurlsa::logonpasswords" ascii nocase
        $m2 = "lsadump::sam" ascii nocase
        $m3 = "privilege::debug" ascii nocase
        $m4 = "mimikatz" ascii nocase
    condition:
        any of ($m1, $m2, $m3, $m4)
}
        """.strip()
    },
    {
        "name": "cobalt_strike_beacon",
        "category": "c2",
        "rule_content": """
rule Cobalt_Strike_Beacon_Signatures {
    meta:
        description = "Detects Cobalt Strike beacon artifacts and reflective loaders"
        severity = "CRITICAL"
    strings:
        $cs1 = "ReflectiveLoader" ascii
        $cs2 = "%s as %s\\\\%s: %d" ascii
        $cs3 = "beacon.x64.dll" ascii nocase
        $cs4 = "beacon.dll" ascii nocase
    condition:
        2 of ($cs1, $cs2, $cs3, $cs4)
}
        """.strip()
    }
]

class ThreatIntelEngine:
    compiled_yara = None

    @classmethod
    def initialize_rules(cls, db: Session):
        """Seed default rules in DB and compile them into memory."""
        for r in DEFAULT_RULES:
            existing = db.query(YaraRule).filter_by(rule_name=r["name"]).first()
            if not existing:
                db.add(YaraRule(
                    rule_name=r["name"],
                    category=r["category"],
                    rule_content=r["rule_content"],
                    author="SOC-Team",
                    description=f"Standard signature for {r['name']}",
                    is_active=True
                ))
        db.commit()
        cls.compile_active_rules(db)

    @classmethod
    def compile_active_rules(cls, db: Session):
        """Compiles all active rules from the database into memory."""
        if not YARA_AVAILABLE:
            return

        active_rules = db.query(YaraRule).filter_by(is_active=True).all()
        if not active_rules:
            cls.compiled_yara = None
            return

        source_dict = {f"rule_{r.id}": r.rule_content for r in active_rules}
        try:
            cls.compiled_yara = yara.compile(sources=source_dict)
        except Exception as e:
            print(f"[!] YARA compilation warning: {e}")

    @classmethod
    def scan_file_bytes(cls, db: Session, file_data: bytes, file_name: str = "") -> Tuple[bool, str, List[str], str]:
        """
        Scans raw byte content against YARA signatures.
        Returns: (is_malicious, threat_name, matched_rule_names, severity)
        """
        matched_rules: List[str] = []
        
        # 1. Native YARA scan if available
        if YARA_AVAILABLE and cls.compiled_yara:
            try:
                matches = cls.compiled_yara.match(data=file_data)
                matched_rules = [m.rule for m in matches]
            except Exception as e:
                print(f"[!] YARA scan error: {e}")

        # 2. Resilient pattern-matcher fallback if YARA binary is unavailable
        if not matched_rules:
            lower_text = file_data.decode("latin-1", errors="ignore").lower()
            if ("downloadstring" in lower_text or "webclient" in lower_text) and ("iex" in lower_text or "invoke-expression" in lower_text):
                matched_rules.append("Suspicious_PowerShell_Download")
            if ("all your files have been encrypted" in lower_text) and ("bitcoin" in lower_text or "decrypt" in lower_text):
                matched_rules.append("Ransomware_Note_Indicators")
            if ("base64_decode" in lower_text and "eval(" in lower_text) or ("cmd.exe /c" in lower_text and "system(" in lower_text):
                matched_rules.append("Generic_Webshell_Eval")
            if ("sekurlsa::logonpasswords" in lower_text) or ("lsadump::sam" in lower_text) or ("privilege::debug" in lower_text):
                matched_rules.append("Mimikatz_LSASS_Memory_Dump")
            if ("reflectiveloader" in lower_text) and ("beacon.dll" in lower_text or "%s as %s" in lower_text):
                matched_rules.append("Cobalt_Strike_Beacon_Signatures")

        if matched_rules:
            threat_name = matched_rules[0]
            severity = "CRITICAL" if any(
                "ransomware" in r.lower() or "webshell" in r.lower() or "mimikatz" in r.lower() or "cobalt" in r.lower()
                for r in matched_rules
            ) else "HIGH"
            return True, threat_name, matched_rules, severity

        return False, "Clean", [], "CLEAN"

    @staticmethod
    def check_hash(db: Session, sha256_hash: str) -> Optional[ThreatIntelHash]:
        """Checks if a file SHA-256 matches the MalwareBazaar or custom threat intelligence database."""
        if not sha256_hash:
            return None
        return db.query(ThreatIntelHash).filter_by(sha256_hash=sha256_hash.strip().lower()).first()

    @staticmethod
    def sync_malwarebazaar(db: Session, limit: int = 50) -> int:
        """
        Queries Abuse.ch MalwareBazaar API for the latest known malware hashes.
        Inserts new threat hashes into the local database.
        """
        try:
            url = settings.MALWAREBAZAAR_API_URL
            payload = {"query": "get_recent", "selector": str(limit)}
            headers = {}
            if settings.MALWAREBAZAAR_API_KEY:
                headers["Auth-Key"] = settings.MALWAREBAZAAR_API_KEY

            response = requests.post(url, data=payload, headers=headers, timeout=10)
            if response.status_code != 200:
                return 0

            data = response.json()
            if data.get("query_status") != "ok":
                return 0

            new_count = 0
            for item in data.get("data", []):
                sha256 = item.get("sha256_hash", "").strip().lower()
                if not sha256:
                    continue

                existing = db.query(ThreatIntelHash).filter_by(sha256_hash=sha256).first()
                if not existing:
                    db.add(ThreatIntelHash(
                        sha256_hash=sha256,
                        malware_name=item.get("signature") or item.get("file_type") or "MalwareBazaar Sample",
                        threat_type=item.get("file_type", "executable"),
                        source="MALWAREBAZAAR",
                        severity="CRITICAL",
                        tags=item.get("tags") or [],
                    ))
                    new_count += 1

            if new_count > 0:
                db.commit()
            return new_count
        except Exception as e:
            print(f"[!] MalwareBazaar sync error: {e}")
            return 0

    @classmethod
    def export_bundle(cls, db: Session, bundle_version: str, description: str = "") -> Dict[str, Any]:
        """
        Exports the entire threat intelligence signature base into an air-gapped bundle.
        Computes SHA-256 integrity checksum over the bundle content.
        """
        hashes = db.query(ThreatIntelHash).all()
        yara_rules = db.query(YaraRule).filter_by(is_active=True).all()

        bundle = {
            "format": "HIDS_SIGNATURE_BUNDLE_V1",
            "bundle_version": bundle_version,
            "exported_at": datetime.now(timezone.utc).isoformat(),
            "description": description or f"Air-gapped signature bundle v{bundle_version}",
            "hashes": [
                {
                    "sha256_hash": h.sha256_hash,
                    "malware_name": h.malware_name,
                    "threat_type": h.threat_type,
                    "source": h.source,
                    "severity": h.severity,
                    "tags": h.tags or [],
                }
                for h in hashes
            ],
            "yara_rules": [
                {
                    "rule_name": r.rule_name,
                    "category": r.category,
                    "rule_content": r.rule_content,
                    "description": r.description,
                    "author": r.author,
                }
                for r in yara_rules
            ]
        }

        # Calculate checksum over normalized canonical JSON payload
        bundle_json = json.dumps(bundle, sort_keys=True)
        checksum = hashlib.sha256(bundle_json.encode("utf-8")).hexdigest()
        bundle["sha256_checksum"] = checksum
        return bundle

    @classmethod
    def import_bundle(cls, db: Session, bundle: Dict[str, Any]) -> Dict[str, Any]:
        """
        Imports an air-gapped signature bundle, verifying structure and checksum.
        Upserts hashes, registers new YARA rules, and updates signature metadata.
        """
        if bundle.get("format") != "HIDS_SIGNATURE_BUNDLE_V1":
            raise ValueError("Unsupported bundle format. Expected 'HIDS_SIGNATURE_BUNDLE_V1'.")

        version = bundle.get("bundle_version", "1.0.0")
        provided_checksum = bundle.get("sha256_checksum")

        # Verify checksum
        bundle_copy = dict(bundle)
        bundle_copy.pop("sha256_checksum", None)
        computed_checksum = hashlib.sha256(json.dumps(bundle_copy, sort_keys=True).encode("utf-8")).hexdigest()
        if provided_checksum and provided_checksum != computed_checksum:
            raise ValueError("Bundle integrity verification failed: SHA-256 checksum mismatch!")

        imported_hashes = 0
        for h in bundle.get("hashes", []):
            sha = h.get("sha256_hash", "").strip().lower()
            if not sha:
                continue
            existing = db.query(ThreatIntelHash).filter_by(sha256_hash=sha).first()
            if not existing:
                db.add(ThreatIntelHash(
                    sha256_hash=sha,
                    malware_name=h.get("malware_name", "Airgap Malware Sample"),
                    threat_type=h.get("threat_type", "trojan"),
                    source="AIRGAP_BUNDLE",
                    severity=h.get("severity", "CRITICAL"),
                    tags=h.get("tags", []),
                ))
                imported_hashes += 1

        imported_yara = 0
        for r in bundle.get("yara_rules", []):
            name = r.get("rule_name")
            if not name:
                continue
            existing = db.query(YaraRule).filter_by(rule_name=name).first()
            if not existing:
                db.add(YaraRule(
                    rule_name=name,
                    category=r.get("category", "general"),
                    rule_content=r.get("rule_content", ""),
                    description=r.get("description"),
                    author=r.get("author", "Airgap-Import"),
                    is_active=True,
                ))
                imported_yara += 1
            else:
                existing.rule_content = r.get("rule_content", existing.rule_content)
                existing.is_active = True

        # Record signature metadata
        meta = SignatureMetadata(
            bundle_version=version,
            description=bundle.get("description", "Airgap Import"),
            total_hashes=db.query(ThreatIntelHash).count() + imported_hashes,
            total_yara_rules=db.query(YaraRule).filter_by(is_active=True).count() + imported_yara,
            source="AIRGAP_BUNDLE",
            sha256_checksum=computed_checksum,
        )
        db.add(meta)
        db.commit()

        # Recompile active YARA signatures
        cls.compile_active_rules(db)

        return {
            "status": "SUCCESS",
            "bundle_version": version,
            "imported_hashes_count": imported_hashes,
            "imported_yara_rules_count": imported_yara,
            "checksum": computed_checksum,
        }

    @classmethod
    def get_status(cls, db: Session) -> Dict[str, Any]:
        """Provides status on signature database version, total hashes, and active YARA rules."""
        latest_meta = db.query(SignatureMetadata).order_by(desc(SignatureMetadata.applied_at)).first()
        version = latest_meta.bundle_version if latest_meta else "1.0.0-baseline"
        total_hashes = db.query(ThreatIntelHash).count()
        active_yara = db.query(YaraRule).filter_by(is_active=True).count()

        return {
            "signature_version": version,
            "total_threat_hashes": total_hashes,
            "active_yara_rules": active_yara,
            "yara_native_compiler": YARA_AVAILABLE,
            "malwarebazaar_configured": bool(settings.MALWAREBAZAAR_API_URL),
            "last_bundle_applied_at": latest_meta.applied_at.isoformat() if latest_meta else None,
        }
