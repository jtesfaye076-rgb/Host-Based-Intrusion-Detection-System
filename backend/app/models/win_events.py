from datetime import datetime
from typing import Optional, Dict, Any
from sqlalchemy import String, Integer, BigInteger, Text, DateTime, ForeignKey, JSON
from sqlalchemy.orm import Mapped, mapped_column, relationship

from backend.app.models.base import Base, utc_now

class WindowsEventRecord(Base):
    __tablename__ = "windows_event_records"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    endpoint_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("endpoints.id", ondelete="CASCADE"), index=True, nullable=False
    )
    
    # Event Identifiers & Channels
    channel: Mapped[str] = mapped_column(String(32), index=True, nullable=False)  # Security, System, Application
    event_id: Mapped[int] = mapped_column(Integer, index=True, nullable=False)
    record_id: Mapped[int] = mapped_column(BigInteger, default=0, index=True)
    
    # Metadata
    provider_name: Mapped[str] = mapped_column(String(255), default="")
    computer_name: Mapped[str] = mapped_column(String(255), default="")
    time_generated: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, index=True, nullable=False
    )
    level: Mapped[str] = mapped_column(String(32), default="Information")
    task_category: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    message: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    
    # Parsed structured event payload (LogonType, TargetUserName, SubjectUserName, Status, ServiceName)
    event_data: Mapped[Dict[str, Any]] = mapped_column(JSON, default=dict)
    raw_xml: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    # Relationship
    endpoint: Mapped["Endpoint"] = relationship("Endpoint", back_populates="windows_events")
