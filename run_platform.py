"""
HIDS Enterprise Platform Unified Launcher.
Supports validated deployment modes:
  1. standalone: Single-PC operation. In-process local collection, local detection, SQLite, and Web Dashboard.
  2. server:     Central Server operation. Dual gRPC listeners (50051/50052) with mTLS, self-monitoring, and Web Dashboard.
  3. agent:      Remote Endpoint Agent. Harvests OS telemetry & Event Logs with persistent local spool.
  4. hybrid:     Hybrid operation. Local detection/storage + upstream event forwarding.
"""
import os
import sys
import argparse
import subprocess
from pathlib import Path

# Ensure unbuffered output
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(line_buffering=True)
if hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(line_buffering=True)

ROOT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT_DIR))

def parse_args():
    parser = argparse.ArgumentParser(
        description="HIDS Enterprise — Production Security Monitoring Platform Launcher",
        formatter_class=argparse.RawTextHelpFormatter,
    )
    parser.add_argument(
        "positional_mode",
        nargs="?",
        default=None,
        choices=["standalone", "server", "agent", "hybrid", "backend"],
        help="Deployment mode shortcut: standalone | server | agent | hybrid",
    )
    parser.add_argument(
        "--mode",
        dest="flag_mode",
        choices=["standalone", "server", "agent", "hybrid"],
        default=None,
        help="Explicit deployment mode selection:\n"
             "  standalone : Complete system on one PC. Local monitoring without network gRPC.\n"
             "  server     : Central server receiving multi-endpoint gRPC streams.\n"
             "  agent      : Remote agent daemon streaming to a central server.\n"
             "  hybrid     : Local analysis and selective central forwarding.\n",
    )
    parser.add_argument(
        "--skip-preflight",
        action="store_true",
        help="Skip pre-flight diagnostics check (Not recommended in production)",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=8000,
        help="REST API and Dashboard listening port (default: 8000)",
    )
    return parser.parse_args()

def main():
    args = parse_args()
    
    # Resolve selected mode: flag takes priority, then positional, then env var, default: standalone
    selected_mode = (
        args.flag_mode
        or args.positional_mode
        or os.getenv("HIDS_DEPLOYMENT_MODE", "standalone")
    ).lower()

    if selected_mode == "backend":
        selected_mode = "server"

    # Export to environment for all modules
    os.environ["HIDS_DEPLOYMENT_MODE"] = selected_mode

    from backend.app.config import DeploymentMode, settings
    from backend.app.preflight import run_preflight_checks, print_preflight_banner

    dep_mode = DeploymentMode(selected_mode)

    # 1. Run Pre-flight Diagnostics
    if not args.skip_preflight and dep_mode != DeploymentMode.AGENT:
        report = run_preflight_checks(dep_mode)
        print_preflight_banner(report)
        if not report["can_start"]:
            print("[-] FATAL: Cannot start HIDS Enterprise due to failing critical checks.", file=sys.stderr)
            print("[-] Please resolve the prerequisites above or run with elevated permissions.", file=sys.stderr)
            sys.exit(1)

    # 2. Execute target mode runtime
    if dep_mode == DeploymentMode.AGENT:
        print("\n========================================================")
        print("[*] STARTING REMOTE ENDPOINT AGENT DAEMON...")
        print(f"    - Target Central Server: {settings.GRPC_HOST}:{settings.GRPC_EDR_PORT}")
        print(f"    - Local Endpoint ID:     {settings.LOCAL_ENDPOINT_ID}")
        print("========================================================\n", flush=True)
        subprocess.run([sys.executable, "-u", "-m", "agent.main"], cwd=str(ROOT_DIR))

    elif dep_mode == DeploymentMode.STANDALONE:
        import uvicorn
        print("\n========================================================")
        print("[*] STARTING HIDS ENTERPRISE — STANDALONE SINGLE-PC MODE")
        print("    - Architecture:          Self-contained Single Host Monitoring")
        print(f"    - Monitored Computer:    {settings.LOCAL_HOSTNAME} ({settings.LOCAL_ENDPOINT_ID})")
        print(f"    - REST API & WebSockets: http://127.0.0.1:{args.port}")
        print(f"    - SOC Dashboard UI:      http://127.0.0.1:{args.port}/")
        print("    - External gRPC Ports:   DISABLED (In-Process Direct Ingestion)")
        print("========================================================\n", flush=True)
        uvicorn.run("backend.app.main:app", host="127.0.0.1", port=args.port, reload=False, log_level="info")

    elif dep_mode in (DeploymentMode.SERVER, DeploymentMode.HYBRID):
        import uvicorn
        label = "CENTRAL MULTI-PC SERVER" if dep_mode == DeploymentMode.SERVER else "HYBRID MODE"
        print("\n========================================================")
        print(f"[*] STARTING HIDS ENTERPRISE — {label}")
        print(f"    - Server Endpoint ID:    {settings.LOCAL_ENDPOINT_ID}")
        print(f"    - REST API & WebSockets: http://{settings.API_HOST}:{args.port}")
        print(f"    - SOC Dashboard UI:      http://127.0.0.1:{args.port}/")
        print(f"    - Sentinel EDR gRPC:     {settings.GRPC_HOST}:{settings.GRPC_EDR_PORT}")
        print(f"    - HIDS Ingestion gRPC:   {settings.GRPC_HOST}:{settings.GRPC_HIDS_PORT}")
        print(f"    - Mutual TLS Enabled:    {settings.GRPC_MTLS_ENABLED}")
        print("========================================================\n", flush=True)
        uvicorn.run("backend.app.main:app", host=settings.API_HOST, port=args.port, reload=False, log_level="info")

if __name__ == "__main__":
    main()
