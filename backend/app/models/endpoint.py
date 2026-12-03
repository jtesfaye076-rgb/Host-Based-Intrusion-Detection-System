from datetime import datetime
from typing import List, Optional
from sqlalchemy import String, Integer, BigInteger, Boolean, DateTime
from sqlalchemy.orm import Mapped, mapped_column, relationship

from backend.app.models.base import Base, TimestampMixin, utc_now

class Endpoint(Base, TimestampMixin):
    __tablename__ = "endpoints"

    id: Mapped[str] = mapped_column(String(64), primary_key=True, index=True)
    hostname: Mapped[str] = mapped_column(String(255), index=True, nullable=False)
    ip_address: Mapped[str] = mapped_column(String(64), nullable=False)
    mac_address: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    os_name: Mapped[str] = mapped_column(String(128), default="Windows")
    os_version: Mapped[str] = mapped_column(String(128), default="")
    os_architecture: Mapped[str] = mapped_column(String(32), default="x64")
    agent_version: Mapped[str] = mapped_column(String(32), default="1.0.0")
    
    # Status: ONLINE, OFFLINE, ISOLATED, DEGRADED
    status: Mapped[str] = mapped_column(String(32), default="ONLINE", index=True)
    is_isolated: Mapped[bool] = mapped_column(Boolean, default=False)
    
    # Endpoint Security Posture
    firewall_enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    defender_enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    active_user: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    
    # Specs & Uptime
    cpu_cores: Mapped[int] = mapped_column(Integer, default=1)
    total_ram_bytes: Mapped[int] = mapped_column(BigInteger, default=0)
    total_disk_bytes: Mapped[int] = mapped_column(BigInteger, default=0)
    uptime_seconds: Mapped[int] = mapped_column(BigInteger, default=0)
    
    # Heartbeat Timestamps
    last_heartbeat: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utc_now,
        index=True,
    )
    registered_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utc_now,
    )

    # Relationships
    telemetry_records: Mapped[List["TelemetryRecord"]] = relationship(
        "TelemetryRecord", back_populates="endpoint", cascade="all, delete-orphan"
    )
    windows_events: Mapped[List["WindowsEventRecord"]] = relationship(
        "WindowsEventRecord", back_populates="endpoint", cascade="all, delete-orphan"
    )
    fim_records: Mapped[List["FIMRecord"]] = relationship(
        "FIMRecord", back_populates="endpoint", cascade="all, delete-orphan"
    )
    process_events: Mapped[List["ProcessEventRecord"]] = relationship(
        "ProcessEventRecord", back_populates="endpoint", cascade="all, delete-orphan"
    )
    network_events: Mapped[List["NetworkEventRecord"]] = relationship(
        "NetworkEventRecord", back_populates="endpoint", cascade="all, delete-orphan"
    )
    registry_events: Mapped[List["RegistryEventRecord"]] = relationship(
        "RegistryEventRecord", back_populates="endpoint", cascade="all, delete-orphan"
    )
    usb_events: Mapped[List["USBEventRecord"]] = relationship(
        "USBEventRecord", back_populates="endpoint", cascade="all, delete-orphan"
    )
    baselines: Mapped[List["EndpointBaseline"]] = relationship(
        "EndpointBaseline", back_populates="endpoint", cascade="all, delete-orphan"
    )
    anomalies: Mapped[List["AnomalyRecord"]] = relationship(
        "AnomalyRecord", back_populates="endpoint", cascade="all, delete-orphan"
    )
    incidents: Mapped[List["CorrelationIncident"]] = relationship(
        "CorrelationIncident", back_populates="endpoint", cascade="all, delete-orphan"
    )
    actions: Mapped[List["IncidentResponseAction"]] = relationship(
        "IncidentResponseAction", back_populates="endpoint", cascade="all, delete-orphan"
    )
    commands: Mapped[List["RemoteCommand"]] = relationship(
        "RemoteCommand", back_populates="endpoint", cascade="all, delete-orphan"
    )
    common_events: Mapped[List["CommonSecurityEvent"]] = relationship(
        "CommonSecurityEvent", back_populates="endpoint", cascade="all, delete-orphan"
    )
    installed_software: Mapped[List["InstalledSoftware"]] = relationship(
        "InstalledSoftware", back_populates="endpoint", cascade="all, delete-orphan"
    )
