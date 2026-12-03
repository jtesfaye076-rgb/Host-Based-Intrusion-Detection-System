"""
Software & Hardware Inventory Data Models.
Tracks installed software applications, versions, vendors, and host inventory per endpoint.
"""
from datetime import datetime
from typing import Optional
from sqlalchemy import String, Integer, DateTime, Boolean, ForeignKey
from sqlalchemy.orm import Mapped, mapped_column, relationship

from backend.app.models.base import Base, utc_now

class InstalledSoftware(Base):
    __tablename__ = "installed_software"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    endpoint_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("endpoints.id", ondelete="CASCADE"), index=True, nullable=False
    )
    name: Mapped[str] = mapped_column(String(255), index=True, nullable=False)
    version: Mapped[str] = mapped_column(String(128), default="")
    vendor: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    install_date: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    install_location: Mapped[Optional[str]] = mapped_column(String(1024), nullable=True)
    architecture: Mapped[str] = mapped_column(String(32), default="x64")
    first_detected: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)
    last_detected: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)

    endpoint: Mapped["Endpoint"] = relationship("Endpoint", back_populates="installed_software")
