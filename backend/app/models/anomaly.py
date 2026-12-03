from datetime import datetime
from typing import Optional, Dict, Any, List
from sqlalchemy import String, Integer, Float, Text, DateTime, ForeignKey, JSON
from sqlalchemy.orm import Mapped, mapped_column, relationship

from backend.app.models.base import Base, utc_now

class AnomalyRecord(Base):
    __tablename__ = "anomalies"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    endpoint_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("endpoints.id", ondelete="CASCADE"), index=True, nullable=False
    )
    timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, index=True, nullable=False
    )

    # Detection Classification: "RULE" or "STATISTICAL"
    detection_type: Mapped[str] = mapped_column(String(32), index=True, nullable=False)
    rule_id: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    severity: Mapped[str] = mapped_column(String(32), index=True, nullable=False)  # LOW, MEDIUM, HIGH, CRITICAL

    # Traceable Statistical Evidence Fields
    # z = (observed - baseline_mean) / baseline_std_dev
    metric_name: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    z_score: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    baseline_mean: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    baseline_std_dev: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    observed_value: Mapped[Optional[float]] = mapped_column(Float, nullable=True)

    # Plain English Evidence with Mathematical Explanation
    plain_english_evidence: Mapped[str] = mapped_column(Text, nullable=False)

    # Status: OPEN, ACKNOWLEDGED, RESOLVED, FALSE_POSITIVE
    status: Mapped[str] = mapped_column(String(32), default="OPEN", index=True)

    # Contextual Raw Metadata (Event details, offending PID, file path, user SID)
    details: Mapped[Dict[str, Any]] = mapped_column(JSON, default=dict)

    # Relationships
    endpoint: Mapped["Endpoint"] = relationship("Endpoint", back_populates="anomalies")
    response_actions: Mapped[List["IncidentResponseAction"]] = relationship(
        "IncidentResponseAction", back_populates="anomaly", cascade="all, delete-orphan"
    )
