"""
Database configuration and session management using SQLAlchemy 2.0.
"""
from typing import Generator
from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker, Session, DeclarativeBase
from sqlalchemy.engine import Engine

from backend.app.config import settings

# Engine configuration with connection pooling and SQLite support
connect_args = {}
if settings.DATABASE_URL.startswith("sqlite"):
    connect_args = {"check_same_thread": False}

engine: Engine = create_engine(
    settings.DATABASE_URL,
    connect_args=connect_args,
    echo=False,
    future=True,
)

# Enable Foreign Keys & Write-Ahead Logging (WAL) mode for SQLite
@event.listens_for(engine, "connect")
def set_sqlite_pragma(dbapi_connection, connection_record):
    if settings.DATABASE_URL.startswith("sqlite"):
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.execute("PRAGMA journal_mode=WAL")
        cursor.execute("PRAGMA synchronous=NORMAL")
        cursor.close()

# Session factory
SessionLocal = sessionmaker(
    bind=engine,
    autocommit=False,
    autoflush=False,
    expire_on_commit=False,
)

def get_db() -> Generator[Session, None, None]:
    """Dependency for obtaining a database session."""
    db: Session = SessionLocal()
    try:
        yield db
    finally:
        db.close()

def init_db() -> None:
    """Initialize database tables."""
    from backend.app.models.base import Base
    # Import all models so that Base.metadata has all table schemas registered
    import backend.app.models.endpoint
    import backend.app.models.telemetry
    import backend.app.models.win_events
    import backend.app.models.fim
    import backend.app.models.monitoring
    import backend.app.models.baseline
    import backend.app.models.anomaly
    import backend.app.models.incident
    import backend.app.models.response
    import backend.app.models.threat_intel
    import backend.app.models.user
    import backend.app.models.audit
    import backend.app.models.common_event
    import backend.app.models.inventory

    Base.metadata.create_all(bind=engine)
