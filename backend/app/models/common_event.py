"""
Common Event Model for HIDS Enterprise.
Provides a unified schema for security events ingested from both local collectors
(Standalone & Central Server self-monitoring) and remote endpoints (mTLS gRPC).
"""
import uuid
from datetime import datetime
from typing import Optional, Dict, Any
from sqlalchemy import String, Integer, DateTime, JSON, Text, ForeignKey, Index
from sqlalchemy.orm import Mapped, mapped_column, relationship

from backend.app.models.base import Base, utc_now

class CommonSecurityEvent(Base):
    __tablename__ = "common_security_events"

    # Unique Event Identification
    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=lambda: str(uuid.uuid4()), index=True)
    event_timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, index=True, nullable=False)
    ingest_timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, index=True, nullable=False)

    # Origin & Host Identity
    endpoint_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("endpoints.id", ondelete="CASCADE"), index=True, nullable=False
    )
    hostname: Mapped[str] = mapped_column(String(255), index=True, nullable=False)
    os_name: Mapped[str] = mapped_column(String(64), default="Windows")
    os_version: Mapped[str] = mapped_column(String(128), default="")
    os_architecture: Mapped[str] = mapped_column(String(32), default="x64")

    # Collector Taxonomy
    collector: Mapped[str] = mapped_column(String(64), index=True, nullable=False)  # WIN_EVENT, FIM, PROCESS, NETWORK, REGISTRY, USB, TELEMETRY, SCA, ROOTKIT
    source: Mapped[str] = mapped_column(String(255), index=True, nullable=False)    # e.g., "Microsoft-Windows-Security-Auditing", "FIM_ENGINE", "SYSTEM_SCA"
    category: Mapped[str] = mapped_column(String(64), index=True, nullable=False)  # AUTHENTICATION, INTEGRITY, EXECUTION, NETWORK, CONFIG_ASSESSMENT, ROOTKIT
    event_type: Mapped[str] = mapped_column(String(128), index=True, nullable=False)# LOGON_FAILURE, FILE_MODIFIED, PROCESS_START, etc.
    severity: Mapped[str] = mapped_column(String(32), index=True, default="INFORMATIONAL") # INFORMATIONAL, LOW, MEDIUM, HIGH, CRITICAL

    # First-Class Filter Fields (Extracted for High-Speed SOC Queries)
    file_path: Mapped[Optional[str]] = mapped_column(String(1024), index=True, nullable=True)
    process_name: Mapped[Optional[str]] = mapped_column(String(255), index=True, nullable=True)
    pid: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    username: Mapped[Optional[str]] = mapped_column(String(128), index=True, nullable=True)
    source_ip: Mapped[Optional[str]] = mapped_column(String(64), index=True, nullable=True)
    destination_ip: Mapped[Optional[str]] = mapped_column(String(64), index=True, nullable=True)
    sha256_hash: Mapped[Optional[str]] = mapped_column(String(64), index=True, nullable=True)

    # Structured Event Data
    data: Mapped[Dict[str, Any]] = mapped_column(JSON, default=dict)

    # Collection Telemetry & Health
    collection_status: Mapped[str] = mapped_column(String(32), default="SUCCESS")  # SUCCESS, PARTIAL, ACCESS_DENIED, ERROR
    error_message: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    # Database Relationships
    endpoint: Mapped["Endpoint"] = relationship("Endpoint", back_populates="common_events")

    __table_args__ = (
        Index("ix_common_events_endpoint_time", "endpoint_id", "event_timestamp"),
        Index("ix_common_events_category_time", "category", "event_timestamp"),
    )
