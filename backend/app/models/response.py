from datetime import datetime
from typing import Optional, Dict, Any
from sqlalchemy import String, Integer, Text, DateTime, ForeignKey, JSON
from sqlalchemy.orm import Mapped, mapped_column, relationship

from backend.app.models.base import Base, utc_now

class IncidentResponseAction(Base):
    __tablename__ = "incident_response_actions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    
    # Linked Incident and/or Anomaly
    incident_id: Mapped[Optional[int]] = mapped_column(
        Integer, ForeignKey("correlation_incidents.id", ondelete="SET NULL"), nullable=True, index=True
    )
    anomaly_id: Mapped[Optional[int]] = mapped_column(
        Integer, ForeignKey("anomalies.id", ondelete="SET NULL"), nullable=True, index=True
    )
    endpoint_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("endpoints.id", ondelete="CASCADE"), index=True, nullable=False
    )

    # Action Type
    # POPUP_MESSAGE, AUDIBLE_BEEP, EMAIL_ALERT, LOCK_WORKSTATION, QUARANTINE_FILE, RESTORE_FILE, KILL_PROCESS, STOP_SERVICE
    action_type: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    action_payload: Mapped[Dict[str, Any]] = mapped_column(JSON, default=dict)
    severity: Mapped[str] = mapped_column(String(32), default="MEDIUM")
    
    # Lifecycle Status: AWAITING_DECISION, APPROVED, EXECUTED, CANCELLED, FAILED
    status: Mapped[str] = mapped_column(String(32), default="AWAITING_DECISION", index=True)
    
    suggested_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, index=True, nullable=False
    )
    decided_by: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    decided_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    executed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    execution_result: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    # Relationships
    endpoint: Mapped["Endpoint"] = relationship("Endpoint", back_populates="actions")
    incident: Mapped[Optional["CorrelationIncident"]] = relationship(
        "CorrelationIncident", back_populates="actions"
    )
    anomaly: Mapped[Optional["AnomalyRecord"]] = relationship(
        "AnomalyRecord", back_populates="response_actions"
    )


class RemoteCommand(Base):
    __tablename__ = "remote_commands"

    id: Mapped[str] = mapped_column(String(64), primary_key=True, index=True)  # UUID
    endpoint_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("endpoints.id", ondelete="CASCADE"), index=True, nullable=False
    )
    
    # Command Details
    command_type: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    parameters: Mapped[Dict[str, Any]] = mapped_column(JSON, default=dict)
    
    # Status: QUEUED, SENT, EXECUTED, FAILED, TIMED_OUT
    status: Mapped[str] = mapped_column(String(32), default="QUEUED", index=True)
    issued_by: Mapped[Optional[str]] = mapped_column(String(128), default="SYSTEM")
    
    # Timestamps
    issued_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, index=True, nullable=False
    )
    sent_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    executed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    
    # Execution Output
    exit_code: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    output_payload: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    error_message: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    # Relationship
    endpoint: Mapped["Endpoint"] = relationship("Endpoint", back_populates="commands")
