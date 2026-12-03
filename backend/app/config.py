import os
import socket
from enum import Enum
from pathlib import Path
from typing import List, Optional
from pydantic_settings import BaseSettings

BASE_DIR = Path(__file__).resolve().parent.parent.parent

class DeploymentMode(str, Enum):
    STANDALONE = "standalone"  # Single PC: In-process local collection + SQLite + Local Dashboard (No gRPC port exposure)
    SERVER = "server"          # Central Server: Multi-PC gRPC listeners + Local self-monitoring + Postgres/SQLite + SOC Dashboard
    AGENT = "agent"            # Remote Agent: Telemetry & FIM collection + Persistent spool queue -> Central Server gRPC
    HYBRID = "hybrid"          # Hybrid: Local detection & DB + selective forwarding to Central Server

class Settings(BaseSettings):
    PROJECT_NAME: str = "HIDS Enterprise Security Platform"
    ENVIRONMENT: str = "production"
    DEBUG: bool = False
    
    # Deployment Mode
    DEPLOYMENT_MODE: DeploymentMode = DeploymentMode(
        os.getenv("HIDS_DEPLOYMENT_MODE", os.getenv("DEPLOYMENT_MODE", "standalone")).lower()
    )
    
    # Local Computer Identity
    LOCAL_HOSTNAME: str = socket.gethostname()
    LOCAL_ENDPOINT_ID: str = os.getenv("LOCAL_ENDPOINT_ID", f"EP-LOCAL-{socket.gethostname().upper()}")
    
    # Storage & Database
    # Defaults to SQLite in workspace root with WAL mode
    DATABASE_URL: str = os.getenv(
        "DATABASE_URL", 
        f"sqlite:///{BASE_DIR / 'sentinel_edr.db'}"
    )
    
    # gRPC Dual Servers (Active in SERVER and HYBRID modes)
    GRPC_EDR_PORT: int = int(os.getenv("GRPC_EDR_PORT", "50051"))
    GRPC_HIDS_PORT: int = int(os.getenv("GRPC_HIDS_PORT", "50052"))
    GRPC_HOST: str = os.getenv("GRPC_HOST", "0.0.0.0")
    GRPC_MTLS_ENABLED: bool = os.getenv("GRPC_MTLS_ENABLED", "false").lower() in ("true", "1", "yes")
    
    # PKI / TLS Certificates
    CERT_DIR: Path = BASE_DIR / "certs"
    CA_CERT_PATH: Path = BASE_DIR / "certs" / "ca.crt"
    SERVER_CERT_PATH: Path = BASE_DIR / "certs" / "server.crt"
    SERVER_KEY_PATH: Path = BASE_DIR / "certs" / "server.key"
    AGENT_CERT_PATH: Path = BASE_DIR / "certs" / "agent.crt"
    AGENT_KEY_PATH: Path = BASE_DIR / "certs" / "agent.key"
    ENROLLMENT_TOKEN: str = os.getenv("ENROLLMENT_TOKEN", "hids-secops-enroll-token-2026")
    
    # REST API & WebSockets
    API_PORT: int = int(os.getenv("API_PORT", "8000"))
    API_HOST: str = os.getenv("API_HOST", "0.0.0.0")
    CORS_ORIGINS: List[str] = [
        "http://localhost:3000",
        "http://localhost:5173",
        "http://127.0.0.1:3000",
        "http://127.0.0.1:5173",
    ]
    
    # Security & JWT Auth
    SECRET_KEY: str = os.getenv("SECRET_KEY", "sentinel-super-secret-production-grade-key-2026-secops")
    ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 60 * 12  # 12 hours
    MAX_FAILED_LOGINS: int = 5
    ACCOUNT_LOCKOUT_MINUTES: int = 15
    
    # Anomaly Engine Mathematical Guards
    STAT_BASELINE_WINDOW_SIZE: int = 100
    STAT_MIN_SAMPLES_REQUIRED: int = 10
    STAT_STD_DEV_FLOOR: float = 0.5  # Prevents division-by-zero during flat metric periods
    STAT_CPU_MIN_CHANGE: float = 5.0  # Percentage shift minimum to trigger anomaly
    
    # Statistical Severity Thresholds (Z-Score)
    Z_SCORE_CRITICAL: float = 7.0
    Z_SCORE_HIGH: float = 5.0
    Z_SCORE_MEDIUM: float = 3.5
    
    # Multi-Signal Correlation Engine
    CORRELATION_WINDOW_SECONDS: int = 3600  # 1-hour temporal window
    
    # Watchdog & Agent Pruning
    AGENT_OFFLINE_THRESHOLD_SECONDS: int = 45  # Mark offline if no heartbeat in 45s
    WATCHDOG_INTERVAL_SECONDS: int = 30
    
    # Threat Intelligence (Abuse.ch MalwareBazaar)
    MALWAREBAZAAR_API_URL: str = "https://mb-api.abuse.ch/api/v1/"
    MALWAREBAZAAR_SYNC_INTERVAL_HOURS: int = 24
    MALWAREBAZAAR_API_KEY: Optional[str] = os.getenv("MALWAREBAZAAR_API_KEY", None)
    
    # FIM Quarantine & Backup Directories
    QUARANTINE_DIR: Path = BASE_DIR / "quarantine_sandbox"
    FIM_BACKUP_DIR: Path = BASE_DIR / "fim_baselines"
    
    # SMTP Alert Settings
    SMTP_ENABLED: bool = os.getenv("SMTP_ENABLED", "false").lower() in ("true", "1", "yes")
    SMTP_HOST: str = os.getenv("SMTP_HOST", "smtp.gmail.com")
    SMTP_PORT: int = int(os.getenv("SMTP_PORT", "587"))
    SMTP_USERNAME: str = os.getenv("SMTP_USERNAME", "")
    SMTP_PASSWORD: str = os.getenv("SMTP_PASSWORD", "")
    SMTP_FROM_EMAIL: str = os.getenv("SMTP_FROM_EMAIL", "soc-alerts@sentinel-defense.local")
    SMTP_ADMIN_RECIPIENTS: List[str] = ["soc-team@sentinel-defense.local"]

    class Config:
        env_file = ".env"
        extra = "allow"

settings = Settings()
