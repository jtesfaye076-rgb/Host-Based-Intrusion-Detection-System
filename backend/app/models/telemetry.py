from datetime import datetime
from typing import Optional
from sqlalchemy import String, Integer, BigInteger, Float, Boolean, DateTime, ForeignKey
from sqlalchemy.orm import Mapped, mapped_column, relationship

from backend.app.models.base import Base, utc_now

class TelemetryRecord(Base):
    __tablename__ = "telemetry_records"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    endpoint_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("endpoints.id", ondelete="CASCADE"), index=True, nullable=False
    )
    timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, index=True, nullable=False
    )

    # Core Metrics
    cpu_percent: Mapped[float] = mapped_column(Float, default=0.0)
    ram_percent: Mapped[float] = mapped_column(Float, default=0.0)
    ram_used_bytes: Mapped[int] = mapped_column(BigInteger, default=0)
    ram_total_bytes: Mapped[int] = mapped_column(BigInteger, default=0)
    disk_percent: Mapped[float] = mapped_column(Float, default=0.0)
    disk_used_bytes: Mapped[int] = mapped_column(BigInteger, default=0)
    disk_total_bytes: Mapped[int] = mapped_column(BigInteger, default=0)
    
    # Process & Network Counters
    process_count: Mapped[int] = mapped_column(Integer, default=0)
    network_socket_count: Mapped[int] = mapped_column(Integer, default=0)
    
    # I/O Rates
    io_read_bytes_per_sec: Mapped[int] = mapped_column(BigInteger, default=0)
    io_write_bytes_per_sec: Mapped[int] = mapped_column(BigInteger, default=0)
    
    # State & Posture
    uptime_seconds: Mapped[int] = mapped_column(BigInteger, default=0)
    logged_in_user: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    firewall_enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    defender_enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    
    # Behavioral Activity Cadence (for BEHAVIORAL-01 detection)
    mouse_cadence: Mapped[float] = mapped_column(Float, default=0.0)
    keyboard_cadence: Mapped[float] = mapped_column(Float, default=0.0)
    cadence_ratio: Mapped[float] = mapped_column(Float, default=0.0)

    # Relationship
    endpoint: Mapped["Endpoint"] = relationship("Endpoint", back_populates="telemetry_records")
