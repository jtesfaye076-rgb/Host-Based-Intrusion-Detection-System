"""
Security Configuration Assessment (SCA) & Vulnerability Models.
Tracks host security compliance against CIS/NIST baselines and CVE vulnerability correlation.
"""
from datetime import datetime
from typing import Optional, List, Dict, Any
from sqlalchemy import String, Integer, Float, Boolean, Text, DateTime, JSON, ForeignKey
from sqlalchemy.orm import Mapped, mapped_column, relationship

from backend.app.models.base import Base, utc_now

class SCAScanRecord(Base):
    __tablename__ = "sca_scan_records"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    endpoint_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("endpoints.id", ondelete="CASCADE"), index=True, nullable=False
    )
    policy_name: Mapped[str] = mapped_column(String(128), default="CIS Windows Security Baseline v3.0")
    scan_timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, index=True)
    score_percent: Mapped[int] = mapped_column(Integer, default=0)
    passed_count: Mapped[int] = mapped_column(Integer, default=0)
    failed_count: Mapped[int] = mapped_column(Integer, default=0)
    total_checks: Mapped[int] = mapped_column(Integer, default=0)
    checks: Mapped[List[Dict[str, Any]]] = mapped_column(JSON, default=list)

    endpoint: Mapped["Endpoint"] = relationship("Endpoint")


class VulnerabilityRecord(Base):
    __tablename__ = "vulnerability_records"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    endpoint_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("endpoints.id", ondelete="CASCADE"), index=True, nullable=False
    )
    software_name: Mapped[str] = mapped_column(String(255), index=True, nullable=False)
    installed_version: Mapped[str] = mapped_column(String(128), default="")
    cve_id: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    severity: Mapped[str] = mapped_column(String(32), default="HIGH", index=True)
    cvss_score: Mapped[float] = mapped_column(Float, default=7.5)
    description: Mapped[str] = mapped_column(Text, default="")
    remediation: Mapped[str] = mapped_column(Text, default="")
    discovered_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)
    is_resolved: Mapped[bool] = mapped_column(Boolean, default=False, index=True)

    endpoint: Mapped["Endpoint"] = relationship("Endpoint")
