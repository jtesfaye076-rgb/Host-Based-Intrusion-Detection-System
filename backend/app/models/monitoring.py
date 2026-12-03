from datetime import datetime
from typing import Optional
from sqlalchemy import String, Integer, Text, DateTime, ForeignKey
from sqlalchemy.orm import Mapped, mapped_column, relationship

from backend.app.models.base import Base, utc_now

class ProcessEventRecord(Base):
    __tablename__ = "process_event_records"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    endpoint_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("endpoints.id", ondelete="CASCADE"), index=True, nullable=False
    )
    timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, index=True, nullable=False
    )
    event_type: Mapped[str] = mapped_column(String(32), index=True, nullable=False)  # STARTED, TERMINATED
    pid: Mapped[int] = mapped_column(Integer, index=True, nullable=False)
    ppid: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    process_name: Mapped[str] = mapped_column(String(255), index=True, nullable=False)
    executable_path: Mapped[Optional[str]] = mapped_column(String(1024), nullable=True)
    command_line: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    username: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    sha256_hash: Mapped[Optional[str]] = mapped_column(String(64), index=True, nullable=True)
    parent_process_name: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)

    endpoint: Mapped["Endpoint"] = relationship("Endpoint", back_populates="process_events")


class NetworkEventRecord(Base):
    __tablename__ = "network_event_records"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    endpoint_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("endpoints.id", ondelete="CASCADE"), index=True, nullable=False
    )
    timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, index=True, nullable=False
    )
    protocol: Mapped[str] = mapped_column(String(16), default="TCP")
    local_address: Mapped[str] = mapped_column(String(64), default="")
    local_port: Mapped[int] = mapped_column(Integer, default=0)
    remote_address: Mapped[str] = mapped_column(String(64), index=True, default="")
    remote_port: Mapped[int] = mapped_column(Integer, index=True, default=0)
    pid: Mapped[int] = mapped_column(Integer, default=0)
    process_name: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    connection_state: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)

    endpoint: Mapped["Endpoint"] = relationship("Endpoint", back_populates="network_events")


class RegistryEventRecord(Base):
    __tablename__ = "registry_event_records"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    endpoint_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("endpoints.id", ondelete="CASCADE"), index=True, nullable=False
    )
    timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, index=True, nullable=False
    )
    hive: Mapped[str] = mapped_column(String(16), nullable=False)  # HKLM, HKCU
    key_path: Mapped[str] = mapped_column(String(1024), index=True, nullable=False)
    value_name: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    value_data: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    change_type: Mapped[str] = mapped_column(String(32), default="SET_VALUE")

    endpoint: Mapped["Endpoint"] = relationship("Endpoint", back_populates="registry_events")


class USBEventRecord(Base):
    __tablename__ = "usb_event_records"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    endpoint_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("endpoints.id", ondelete="CASCADE"), index=True, nullable=False
    )
    timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, index=True, nullable=False
    )
    action: Mapped[str] = mapped_column(String(32), nullable=False)  # INSERTED, REMOVED
    device_id: Mapped[str] = mapped_column(String(512), nullable=False)
    description: Mapped[Optional[str]] = mapped_column(String(512), nullable=True)
    serial_number: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    vendor_id: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    product_id: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)

    endpoint: Mapped["Endpoint"] = relationship("Endpoint", back_populates="usb_events")
