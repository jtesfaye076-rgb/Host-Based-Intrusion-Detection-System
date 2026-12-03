from datetime import datetime
from typing import Optional
from sqlalchemy import String, Integer, BigInteger, Boolean, Text, DateTime, ForeignKey
from sqlalchemy.orm import Mapped, mapped_column, relationship

from backend.app.models.base import Base, utc_now

class FIMRecord(Base):
    __tablename__ = "fim_records"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    endpoint_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("endpoints.id", ondelete="CASCADE"), index=True, nullable=False
    )
    timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, index=True, nullable=False
    )
    
    file_path: Mapped[str] = mapped_column(String(512), index=True, nullable=False)
    change_type: Mapped[str] = mapped_column(String(32), index=True, nullable=False)  # CREATED, MODIFIED, DELETED, ATTRIBUTES_CHANGED
    
    # Cryptographic Hashes
    sha256_hash: Mapped[str] = mapped_column(String(64), index=True, default="")
    previous_sha256_hash: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    baseline_sha256_hash: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    
    # Unified Diff showing exact line-by-line differences
    unified_diff: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    file_size_bytes: Mapped[int] = mapped_column(BigInteger, default=0)
    
    # Containment & Recovery
    is_quarantined: Mapped[bool] = mapped_column(Boolean, default=False)
    quarantine_path: Mapped[Optional[str]] = mapped_column(String(512), nullable=True)
    is_restored: Mapped[bool] = mapped_column(Boolean, default=False)

    # Relationship
    endpoint: Mapped["Endpoint"] = relationship("Endpoint", back_populates="fim_records")
