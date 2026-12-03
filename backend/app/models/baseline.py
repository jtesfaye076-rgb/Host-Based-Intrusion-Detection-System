from datetime import datetime
from typing import Optional, List
from sqlalchemy import String, Integer, Float, DateTime, ForeignKey, UniqueConstraint, JSON
from sqlalchemy.orm import Mapped, mapped_column, relationship

from backend.app.models.base import Base, utc_now

class EndpointBaseline(Base):
    __tablename__ = "endpoint_baselines"
    __table_args__ = (
        UniqueConstraint("endpoint_id", "metric_name", name="uq_endpoint_metric"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    endpoint_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("endpoints.id", ondelete="CASCADE"), index=True, nullable=False
    )
    metric_name: Mapped[str] = mapped_column(
        String(128), index=True, nullable=False
    )  # e.g. "cpu_percent", "ram_percent", "disk_percent", "process_count", "network_socket_count", "cadence_ratio"

    # Rolling Statistical Distribution Parameters
    mean: Mapped[float] = mapped_column(Float, default=0.0)
    std_dev: Mapped[float] = mapped_column(Float, default=0.0)
    sample_count: Mapped[int] = mapped_column(Integer, default=0)
    window_size: Mapped[int] = mapped_column(Integer, default=100)
    
    # Boundary tracking
    min_value: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    max_value: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    
    # Exact sliding-window values stored as JSON array of floats for exact rolling calculations
    recent_samples: Mapped[List[float]] = mapped_column(JSON, default=list)
    
    last_updated: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, onupdate=utc_now
    )

    endpoint: Mapped["Endpoint"] = relationship("Endpoint", back_populates="baselines")
