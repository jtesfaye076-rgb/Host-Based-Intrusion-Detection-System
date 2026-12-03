from datetime import datetime
from typing import Optional, List
from sqlalchemy import String, Integer, Boolean, Text, DateTime, JSON
from sqlalchemy.orm import Mapped, mapped_column

from backend.app.models.base import Base, utc_now

class ThreatIntelHash(Base):
    __tablename__ = "threat_intel_hashes"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    sha256_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    
    malware_name: Mapped[str] = mapped_column(String(255), default="Unknown Malware")
    threat_type: Mapped[str] = mapped_column(String(128), default="trojan")
    source: Mapped[str] = mapped_column(String(64), default="MALWAREBAZAAR", index=True)  # MALWAREBAZAAR, CUSTOM, INTERNAL
    severity: Mapped[str] = mapped_column(String(32), default="CRITICAL")
    
    tags: Mapped[List[str]] = mapped_column(JSON, default=list)
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)
    last_sync: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, onupdate=utc_now)


class YaraRule(Base):
    __tablename__ = "yara_rules"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    rule_name: Mapped[str] = mapped_column(String(128), unique=True, index=True, nullable=False)
    category: Mapped[str] = mapped_column(String(64), default="general")
    rule_content: Mapped[str] = mapped_column(Text, nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, index=True)
    author: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    description: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, onupdate=utc_now)


class SignatureMetadata(Base):
    __tablename__ = "signature_metadata"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    bundle_version: Mapped[str] = mapped_column(String(64), nullable=False)
    description: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    total_hashes: Mapped[int] = mapped_column(Integer, default=0)
    total_yara_rules: Mapped[int] = mapped_column(Integer, default=0)
    applied_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)
    source: Mapped[str] = mapped_column(String(64), default="AIRGAP_BUNDLE")
    sha256_checksum: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)

