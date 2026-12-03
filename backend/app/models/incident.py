from datetime import datetime
from typing import Optional, Dict, Any, List
from sqlalchemy import String, Integer, Text, DateTime, ForeignKey, JSON
from sqlalchemy.orm import Mapped, mapped_column, relationship

from backend.app.models.base import Base, utc_now

class CorrelationIncident(Base):
    __tablename__ = "correlation_incidents"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    incident_uuid: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    endpoint_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("endpoints.id", ondelete="CASCADE"), index=True, nullable=False
    )
    
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    severity: Mapped[str] = mapped_column(String(32), default="CRITICAL", index=True)  # HIGH, CRITICAL
    status: Mapped[str] = mapped_column(String(32), default="OPEN", index=True)        # OPEN, INVESTIGATING, RESOLVED, CLOSED
    
    # Temporal Correlation Signals (list of correlated anomaly IDs, event IDs, timestamps)
    signals: Mapped[List[Dict[str, Any]]] = mapped_column(JSON, default=list)
    
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, index=True, nullable=False
    )
    resolved_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    
    # Analysis & Resolution notes
    analyst_notes: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    # Relationships
    endpoint: Mapped["Endpoint"] = relationship("Endpoint", back_populates="incidents")
    actions: Mapped[List["IncidentResponseAction"]] = relationship(
        "IncidentResponseAction", back_populates="incident", cascade="all, delete-orphan"
    )
