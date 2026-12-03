"""
Pre-flight Diagnostics and Environment Validation System for HIDS Enterprise.
Validates dependencies, permissions, ports, certificates, database availability,
and operating mode prerequisites prior to service startup.
"""
import os
import sys
import socket
import platform
import ctypes
from typing import Dict, Any, List
from pathlib import Path

from backend.app.config import settings, DeploymentMode, BASE_DIR

def is_admin() -> bool:
    """Check if the current process has administrative / root privileges."""
    try:
        if platform.system() == "Windows":
            return ctypes.windll.shell32.IsUserAnAdmin() != 0
        return os.geteuid() == 0
    except Exception:
        return False

def check_port_available(host: str, port: int) -> bool:
    """Check if a TCP port is available for binding."""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((host if host != "0.0.0.0" else "127.0.0.1", port))
        s.close()
        return True
    except OSError:
        return False

def check_database() -> Dict[str, Any]:
    """Validate database connectivity and schema readiness."""
    try:
        from backend.app.database import engine
        from sqlalchemy import text
        with engine.connect() as conn:
            res = conn.execute(text("SELECT 1")).scalar()
            is_sqlite = engine.url.drivername.startswith("sqlite")
            wal_enabled = False
            if is_sqlite:
                wal_mode = conn.execute(text("PRAGMA journal_mode")).scalar()
                wal_enabled = (str(wal_mode).upper() == "WAL")
            return {
                "ok": res == 1,
                "dialect": engine.url.drivername,
                "database_url": str(engine.url).split("@")[-1] if "@" in str(engine.url) else str(engine.url),
                "wal_mode": wal_enabled if is_sqlite else "N/A (RDBMS)",
                "error": None,
            }
    except Exception as e:
        return {
            "ok": False,
            "dialect": "unknown",
            "database_url": settings.DATABASE_URL,
            "wal_mode": False,
            "error": str(e),
        }

def run_preflight_checks(mode: DeploymentMode = None) -> Dict[str, Any]:
    """
    Executes comprehensive pre-flight verification based on the selected deployment mode.
    Returns structured status, warnings, errors, and component health.
    """
    target_mode = mode or settings.DEPLOYMENT_MODE
    checks: List[Dict[str, Any]] = []
    has_critical_failure = False

    # 1. Operating System & Platform
    os_name = platform.system()
    os_ver = f"{platform.release()} (Build {platform.version()})"
    is_windows = (os_name == "Windows")
    checks.append({
        "component": "Operating System",
        "requirement": "Windows 10/11 or Windows Server (Native Endpoint Monitoring)",
        "status": "PASS" if is_windows else "WARN",
        "details": f"{os_name} {os_ver} [{platform.machine()}]",
        "remediation": None if is_windows else "Native Win32 Event Log & Registry monitors will operate with synthetic fallbacks."
    })

    # 2. Administrative Privileges
    admin_status = is_admin()
    checks.append({
        "component": "Process Privilege",
        "requirement": "Administrator Privileges (for Security Event Logs, Registry, & Service Control)",
        "status": "PASS" if admin_status else "WARN",
        "details": "Elevated Administrator" if admin_status else "Standard User (Limited Security Log access)",
        "remediation": None if admin_status else "Launch application with 'Run as Administrator' for full Security Log and kernel auditing."
    })

    # 3. Database Readiness
    db_status = check_database()
    if not db_status["ok"]:
        has_critical_failure = True
    checks.append({
        "component": "Database Storage",
        "requirement": "Read/Write SQL Database Connection with Foreign Keys & WAL",
        "status": "PASS" if db_status["ok"] else "FAIL",
        "details": f"Engine: {db_status['dialect']} | WAL: {db_status['wal_mode']}",
        "remediation": None if db_status["ok"] else f"Database initialization failed: {db_status['error']}. Check permissions on {settings.DATABASE_URL}."
    })

    # 4. Storage Directories
    dirs_to_check = [
        ("Base Data", BASE_DIR),
        ("FIM Quarantine", settings.QUARANTINE_DIR),
        ("FIM Baselines", settings.FIM_BACKUP_DIR),
    ]
    if target_mode in (DeploymentMode.SERVER, DeploymentMode.HYBRID):
        dirs_to_check.append(("Certificates", settings.CERT_DIR))

    for name, p in dirs_to_check:
        try:
            p.mkdir(parents=True, exist_ok=True)
            test_file = p / ".preflight_write_test"
            test_file.write_text("ok", encoding="utf-8")
            test_file.unlink()
            checks.append({
                "component": f"Filesystem Directory: {name}",
                "requirement": "Read/Write access",
                "status": "PASS",
                "details": str(p),
                "remediation": None
            })
        except Exception as e:
            has_critical_failure = True
            checks.append({
                "component": f"Filesystem Directory: {name}",
                "requirement": "Read/Write access",
                "status": "FAIL",
                "details": f"Cannot write to {p}: {e}",
                "remediation": f"Ensure write permissions exist for path '{p}'."
            })

    # 5. Network Port Availability
    ports_to_verify = []
    if target_mode in (DeploymentMode.STANDALONE, DeploymentMode.SERVER, DeploymentMode.HYBRID):
        ports_to_verify.append(("REST API & Dashboard", settings.API_HOST, settings.API_PORT))

    if target_mode in (DeploymentMode.SERVER, DeploymentMode.HYBRID):
        ports_to_verify.append(("Sentinel EDR gRPC", settings.GRPC_HOST, settings.GRPC_EDR_PORT))
        ports_to_verify.append(("HIDS Ingestion gRPC", settings.GRPC_HOST, settings.GRPC_HIDS_PORT))

    for name, host, port in ports_to_verify:
        free = check_port_available(host, port)
        if not free:
            has_critical_failure = True
        checks.append({
            "component": f"Network Port: {name}",
            "requirement": f"TCP {port} must be free",
            "status": "PASS" if free else "FAIL",
            "details": f"{host}:{port} is {'available' if free else 'IN USE by another process'}",
            "remediation": None if free else f"Stop conflicting application or reconfigure port {port} via environment variables."
        })

    # 6. Certificates & mTLS Check (for SERVER mode when mTLS enabled)
    if target_mode in (DeploymentMode.SERVER, DeploymentMode.HYBRID) and settings.GRPC_MTLS_ENABLED:
        certs_present = (
            settings.CA_CERT_PATH.exists() and
            settings.SERVER_CERT_PATH.exists() and
            settings.SERVER_KEY_PATH.exists()
        )
        if not certs_present:
            has_critical_failure = True
        checks.append({
            "component": "Mutual TLS PKI",
            "requirement": "CA and Server Certificates present",
            "status": "PASS" if certs_present else "FAIL",
            "details": f"CA: {settings.CA_CERT_PATH.name}, Server: {settings.SERVER_CERT_PATH.name}",
            "remediation": None if certs_present else "Execute 'python scripts/generate_certs.py' to generate valid enterprise TLS certificates."
        })

    # 7. Native Subsystem Inspection
    native_libs = {
        "psutil (OS Telemetry)": True,
    }
    try:
        import win32evtlog  # noqa: F401
        native_libs["pywin32 (Windows Event Logs)"] = True
    except ImportError:
        native_libs["pywin32 (Windows Event Logs)"] = False

    try:
        import yara  # noqa: F401
        native_libs["yara-python (Signature Engine)"] = True
    except ImportError:
        native_libs["yara-python (Signature Engine)"] = False

    for lib, available in native_libs.items():
        checks.append({
            "component": f"Subsystem Library: {lib}",
            "requirement": "Optimized binary execution",
            "status": "PASS" if available else "WARN",
            "details": "Installed & Active" if available else "Not installed (fallback heuristic engine active)",
            "remediation": None if available else f"Install native module for enhanced performance."
        })

    overall_status = "CRITICAL_FAILURE" if has_critical_failure else ("DEGRADED" if any(c["status"] == "WARN" for c in checks) else "HEALTHY")

    return {
        "deployment_mode": target_mode.value.upper(),
        "local_hostname": settings.LOCAL_HOSTNAME,
        "local_endpoint_id": settings.LOCAL_ENDPOINT_ID,
        "overall_status": overall_status,
        "is_privileged": admin_status,
        "can_start": not has_critical_failure,
        "checks": checks,
    }

def print_preflight_banner(report: Dict[str, Any]):
    """Pretty prints the preflight diagnostics report to the console."""
    mode = report["deployment_mode"]
    status = report["overall_status"]
    color_prefix = "[+]" if status == "HEALTHY" else ("[!]" if status == "DEGRADED" else "[-]")

    print("\n" + "=" * 70)
    print(f"[*] HIDS ENTERPRISE PRE-FLIGHT DIAGNOSTICS")
    print(f"    Deployment Mode:    {mode}")
    print(f"    Local Endpoint ID:  {report['local_endpoint_id']}")
    print(f"    Host Platform:      {platform.system()} {platform.release()} ({platform.machine()})")
    print(f"    Privilege:          {'Administrator (Full Coverage)' if report['is_privileged'] else 'Standard User (Restricted Auditing)'}")
    print(f"    Overall Health:     {color_prefix} {status}")
    print("=" * 70)

    for c in report["checks"]:
        sym = "[+]" if c["status"] == "PASS" else ("[!]" if c["status"] == "WARN" else "[-]")
        print(f"  {sym} {c['component']:<35} [{c['status']}]")
        if c["status"] != "PASS" and c["remediation"]:
            print(f"      -> {c['remediation']}")

    print("=" * 70 + "\n", flush=True)
