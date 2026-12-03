import os
import uuid
import socket
from pathlib import Path

AGENT_DIR = Path(__file__).resolve().parent
ROOT_DIR = AGENT_DIR.parent
DATA_DIR = AGENT_DIR / "data"
DATA_DIR.mkdir(parents=True, exist_ok=True)

# Generate or persist a deterministic endpoint UUID
ID_FILE = DATA_DIR / "endpoint_id.txt"
if ID_FILE.exists():
    ENDPOINT_ID = ID_FILE.read_text(encoding="utf-8").strip()
else:
    ENDPOINT_ID = f"EP-{socket.gethostname().upper()}-{uuid.uuid4().hex[:6].upper()}"
    ID_FILE.write_text(ENDPOINT_ID, encoding="utf-8")

BACKEND_HOST = os.getenv("BACKEND_HOST", "127.0.0.1")
GRPC_EDR_PORT = int(os.getenv("GRPC_EDR_PORT", "50051"))
GRPC_HIDS_PORT = int(os.getenv("GRPC_HIDS_PORT", "50052"))

HEARTBEAT_INTERVAL_SECONDS = 10
TELEMETRY_INTERVAL_SECONDS = 10

# FIM Directories
FIM_MONITOR_DIR = DATA_DIR / "monitored_critical_files"
FIM_MONITOR_DIR.mkdir(parents=True, exist_ok=True)
FIM_BACKUP_DIR = DATA_DIR / "baseline_backups"
FIM_BACKUP_DIR.mkdir(parents=True, exist_ok=True)
QUARANTINE_DIR = DATA_DIR / "quarantine_sandbox"
QUARANTINE_DIR.mkdir(parents=True, exist_ok=True)

# Bookmarks file for Windows Event Logs
BOOKMARKS_FILE = DATA_DIR / "event_bookmarks.json"

# Mutual TLS (mTLS) Certificates
CERTS_DIR = DATA_DIR / "certs"
CERTS_DIR.mkdir(parents=True, exist_ok=True)
CA_CERT_PATH = CERTS_DIR / "ca.crt" if (CERTS_DIR / "ca.crt").exists() else ROOT_DIR / "certs" / "ca.crt"
AGENT_CERT_PATH = CERTS_DIR / "agent.crt" if (CERTS_DIR / "agent.crt").exists() else ROOT_DIR / "certs" / "agent.crt"
AGENT_KEY_PATH = CERTS_DIR / "agent.key" if (CERTS_DIR / "agent.key").exists() else ROOT_DIR / "certs" / "agent.key"
USE_MTLS = os.getenv("USE_MTLS", "true").lower() in ("true", "1", "yes")
