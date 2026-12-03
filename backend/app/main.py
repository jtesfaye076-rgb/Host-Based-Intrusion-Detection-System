"""
FastAPI Backend Application Entrypoint.
Orchestrates REST API endpoints, WebSockets, background ingestion workers,
APScheduler watchdogs, and Dual gRPC Services (Ports 50051 & 50052).
"""
import asyncio
from datetime import datetime, timezone, timedelta
from contextlib import asynccontextmanager
from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from apscheduler.schedulers.asyncio import AsyncIOScheduler

from backend.app.config import settings, DeploymentMode
from backend.app.database import init_db, SessionLocal
from backend.app.models.user import User
from backend.app.models.endpoint import Endpoint
from backend.app.api.deps import get_password_hash
from backend.app.api.ws import ws_manager
from backend.app.api.auth import router as auth_router
from backend.app.api.endpoints import router as endpoints_router
from backend.app.api.events import router as events_router
from backend.app.api.anomalies import router as anomalies_router
from backend.app.api.incidents import router as incidents_router
from backend.app.api.fim import router as fim_router
from backend.app.api.response import router as response_router
from backend.app.api.threat_intel import router as threat_intel_router
from backend.app.api.overview import router as overview_router
from backend.app.api.system import router as system_router
from backend.app.api.enrollment import router as enrollment_router
from backend.app.api.inventory import router as inventory_router
from backend.app.api.sca import router as sca_router
from backend.app.api.audit import router as audit_router
from backend.app.grpc_services.server import dual_grpc
from backend.app.engine.worker import start_ingestion_worker
from backend.app.engine.threat_intel import ThreatIntelEngine
from backend.app.preflight import run_preflight_checks, print_preflight_banner

scheduler = AsyncIOScheduler()

async def agent_watchdog_task():
    """Prunes stale agents and marks them OFFLINE if no heartbeat in 45s."""
    now = datetime.now(timezone.utc)
    threshold = now - timedelta(seconds=settings.AGENT_OFFLINE_THRESHOLD_SECONDS)
    with SessionLocal() as db:
        stale_agents = (
            db.query(Endpoint)
            .filter(Endpoint.last_heartbeat < threshold, Endpoint.status == "ONLINE")
            .all()
        )
        for ep in stale_agents:
            ep.status = "OFFLINE"
            print(f"[*] Agent watchdog: Endpoint {ep.hostname} ({ep.id}) marked OFFLINE")
        if stale_agents:
            db.commit()

async def malwarebazaar_sync_task():
    """Daily sync with Abuse.ch MalwareBazaar API."""
    with SessionLocal() as db:
        count = ThreatIntelEngine.sync_malwarebazaar(db, limit=50)
        print(f"[*] Automated sync: {count} new hashes imported from MalwareBazaar.")

@asynccontextmanager
async def lifespan(app: FastAPI):
    # 0. Execute Pre-Flight Diagnostics
    report = run_preflight_checks()
    print_preflight_banner(report)
    if not report["can_start"]:
        print("[-] ABORTING: Preflight diagnostics detected unrecoverable system prerequisites.", flush=True)
        raise RuntimeError("Preflight checks failed. Fix critical errors listed above before launching HIDS Enterprise.")

    # 1. Initialize DB and default users/rules
    init_db()
    with SessionLocal() as db:
        admin_user = db.query(User).filter_by(username="admin").first()
        if not admin_user:
            db.add(User(
                username="admin",
                email="admin@sentinel.local",
                hashed_password=get_password_hash("admin123"),
                role="admin",
            ))
            db.commit()
            print("[+] Seeded default administrator account: admin / admin123")
        ThreatIntelEngine.initialize_rules(db)

        # Initialize local endpoint identity in database
        local_ep = db.query(Endpoint).filter_by(id=settings.LOCAL_ENDPOINT_ID).first()
        if not local_ep:
            import psutil
            import platform
            vmem = psutil.virtual_memory()
            disk = psutil.disk_usage("C:\\") if platform.system() == "Windows" else psutil.disk_usage("/")
            local_ep = Endpoint(
                id=settings.LOCAL_ENDPOINT_ID,
                hostname=settings.LOCAL_HOSTNAME,
                ip_address="127.0.0.1",
                os_name=platform.system(),
                os_version=f"{platform.release()} (Build {platform.version()})",
                os_architecture=platform.machine(),
                agent_version="1.0.0",
                cpu_cores=psutil.cpu_count(logical=True) or 4,
                total_ram_bytes=vmem.total,
                total_disk_bytes=disk.total,
                status="ONLINE",
                last_heartbeat=datetime.now(timezone.utc),
            )
            db.add(local_ep)
            db.commit()
            print(f"[+] Initialized Local Endpoint Identity: {settings.LOCAL_HOSTNAME} ({settings.LOCAL_ENDPOINT_ID})")

    # 2. Start Dual gRPC servers ONLY when in SERVER or HYBRID mode
    grpc_started = False
    if settings.DEPLOYMENT_MODE in (DeploymentMode.SERVER, DeploymentMode.HYBRID):
        await dual_grpc.start()
        grpc_started = True
    else:
        print(f"[*] Standalone Mode: External gRPC network servers disabled to minimize local attack surface.")

    # 3. Start Async Ingestion Worker
    worker_task = asyncio.create_task(start_ingestion_worker())

    # 4. Start APScheduler Watchdogs
    scheduler.add_job(agent_watchdog_task, "interval", seconds=settings.WATCHDOG_INTERVAL_SECONDS)
    scheduler.add_job(malwarebazaar_sync_task, "interval", hours=settings.MALWAREBAZAAR_SYNC_INTERVAL_HOURS)
    scheduler.start()
    print("[+] APScheduler agent watchdogs and threat sync started.")

    # 5. Start In-Process Local Collector (Standalone & Server Self-Monitoring)
    from backend.app.engine.local_collector import local_collector
    if settings.DEPLOYMENT_MODE in (DeploymentMode.STANDALONE, DeploymentMode.SERVER, DeploymentMode.HYBRID):
        await local_collector.start()

    yield

    # Shutdown
    scheduler.shutdown()
    worker_task.cancel()
    if local_collector.running:
        await local_collector.stop()
    if grpc_started:
        await dual_grpc.stop()
    print("[*] HIDS Enterprise core successfully stopped.")

app = FastAPI(
    title=settings.PROJECT_NAME,
    version="1.0.0",
    description="Unified Production HIDS & EDR Management Core",
    lifespan=lifespan,
)

# CORS Middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Native WebSockets route for real-time live SOC feed
@app.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket):
    await ws_manager.connect(websocket)
    try:
        while True:
            # Keep connection open and receive heartbeat/messages from client
            _ = await websocket.receive_text()
    except WebSocketDisconnect:
        ws_manager.disconnect(websocket)

# Register REST Routers
app.include_router(auth_router)
app.include_router(endpoints_router)
app.include_router(events_router)
app.include_router(anomalies_router)
app.include_router(incidents_router)
app.include_router(fim_router)
app.include_router(response_router)
app.include_router(threat_intel_router)
app.include_router(overview_router)
app.include_router(system_router)
app.include_router(enrollment_router)
app.include_router(inventory_router)
app.include_router(sca_router)
app.include_router(audit_router)

from pathlib import Path
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse

STATIC_DIR = Path(__file__).resolve().parent / "static"
if STATIC_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")
    assets_dir = STATIC_DIR / "assets"
    if assets_dir.exists():
        app.mount("/assets", StaticFiles(directory=str(assets_dir)), name="assets")

@app.api_route("/", methods=["GET", "HEAD"])
def root():
    index_file = STATIC_DIR / "index.html"
    if index_file.exists():
        return FileResponse(index_file)
    return {
        "platform": settings.PROJECT_NAME,
        "deployment_mode": settings.DEPLOYMENT_MODE.value.upper(),
        "local_hostname": settings.LOCAL_HOSTNAME,
        "local_endpoint_id": settings.LOCAL_ENDPOINT_ID,
        "status": "OPERATIONAL",
        "grpc_active": settings.DEPLOYMENT_MODE in (DeploymentMode.SERVER, DeploymentMode.HYBRID),
        "docs_url": "/docs",
    }
