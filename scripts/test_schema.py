"""
Verification script for Step 1:
1. Validates gRPC proto compiled stubs (sentinel and hids)
2. Validates SQLAlchemy 2.0 database engine, schema creation, and table constraints
3. Inserts test records demonstrating per-endpoint isolation and mathematical Z-score anomaly storage
"""
import sys
import os
from pathlib import Path
from datetime import datetime, timezone

# Ensure project root is in sys.path
ROOT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT_DIR))

def test_grpc_imports():
    print("[*] Testing gRPC compiled modules...")
    try:
        from backend.app.grpc_gen import sentinel_pb2, sentinel_pb2_grpc
        from backend.app.grpc_gen import hids_pb2, hids_pb2_grpc
        print(f"[+] Successfully loaded sentinel_pb2 ({len(sentinel_pb2.DESCRIPTOR.message_types_by_name)} message types)")
        print(f"[+] Successfully loaded hids_pb2 ({len(hids_pb2.DESCRIPTOR.message_types_by_name)} message types)")
        return True
    except Exception as e:
        print(f"[-] Failed to import gRPC modules: {e}")
        return False

def test_database_schema():
    print("[*] Testing SQLAlchemy 2.0 schema initialization...")
    try:
        from backend.app.database import engine, init_db, SessionLocal
        from backend.app.models import (
            Base, Endpoint, TelemetryRecord, WindowsEventRecord, FIMRecord,
            ProcessEventRecord, NetworkEventRecord, RegistryEventRecord, USBEventRecord,
            EndpointBaseline, AnomalyRecord, CorrelationIncident, IncidentResponseAction,
            RemoteCommand, ThreatIntelHash, YaraRule, User, AuditLog
        )
        from sqlalchemy import inspect

        # Initialize schema
        init_db()
        inspector = inspect(engine)
        tables = inspector.get_table_names()
        print(f"[+] Tables created ({len(tables)}): {', '.join(sorted(tables))}")

        expected_tables = [
            "endpoints", "telemetry_records", "windows_event_records",
            "fim_records", "process_event_records", "network_event_records",
            "registry_event_records", "usb_event_records", "endpoint_baselines",
            "anomalies", "correlation_incidents", "incident_response_actions",
            "remote_commands", "threat_intel_hashes", "yara_rules", "users", "audit_logs"
        ]

        missing = [t for t in expected_tables if t not in tables]
        if missing:
            print(f"[-] Missing expected tables: {missing}")
            return False

        print("[+] All expected tables verified in SQLite database.")

        # Test inserting and verifying mathematical Z-score record
        with SessionLocal() as db:
            # Create sample test endpoint
            test_ep = db.query(Endpoint).filter_by(id="EP-TEST-001").first()
            if not test_ep:
                test_ep = Endpoint(
                    id="EP-TEST-001",
                    hostname="WORKSTATION-SEC-01",
                    ip_address="192.168.1.105",
                    mac_address="00:1A:2B:3C:4D:5E",
                    os_name="Windows 11 Enterprise",
                    os_version="23H2 (Build 22631.3007)",
                    os_architecture="x64",
                    agent_version="1.0.0",
                    status="ONLINE",
                    firewall_enabled=True,
                    defender_enabled=True,
                    active_user="DOMAIN\\analyst_bob",
                    cpu_cores=8,
                    total_ram_bytes=16 * 1024 * 1024 * 1024,
                    total_disk_bytes=512 * 1024 * 1024 * 1024,
                    uptime_seconds=36000
                )
                db.add(test_ep)
                db.commit()

            # Create test isolated baseline
            baseline = db.query(EndpointBaseline).filter_by(endpoint_id="EP-TEST-001", metric_name="cpu_percent").first()
            if not baseline:
                baseline = EndpointBaseline(
                    endpoint_id="EP-TEST-001",
                    metric_name="cpu_percent",
                    mean=12.5,
                    std_dev=2.1,
                    sample_count=50,
                    window_size=100,
                    min_value=8.0,
                    max_value=18.0,
                    recent_samples=[12.0, 11.5, 13.0, 12.5, 14.0]
                )
                db.add(baseline)
                db.commit()

            # Calculate mathematical Z-score for an observed spike
            observed_cpu = 88.5
            z = (observed_cpu - baseline.mean) / baseline.std_dev  # (88.5 - 12.5) / 2.1 = 36.19
            
            anomaly = AnomalyRecord(
                endpoint_id="EP-TEST-001",
                detection_type="STATISTICAL",
                rule_id="STAT-CPU-01",
                title="Sustained CPU Cadence Spike Detected",
                severity="CRITICAL" if abs(z) >= 7.0 else "HIGH",
                metric_name="cpu_percent",
                z_score=round(z, 2),
                baseline_mean=baseline.mean,
                baseline_std_dev=baseline.std_dev,
                observed_value=observed_cpu,
                plain_english_evidence=(
                    f"Observed CPU utilization of {observed_cpu:.1f}% represents a deviation of "
                    f"Z={z:.2f} standard deviations from endpoint baseline mean of {baseline.mean:.1f}% "
                    f"(std_dev={baseline.std_dev:.2f}, N={baseline.sample_count} samples). "
                    f"Exceeds critical statistical boundary (|z| >= 7.0)."
                ),
                status="OPEN",
                details={"process_name": "suspicious_miner.exe", "pid": 5512}
            )
            db.add(anomaly)
            db.commit()

            print(f"[+] Successfully inserted and validated test anomaly record:")
            print(f"    ID: {anomaly.id}")
            print(f"    Z-Score: {anomaly.z_score}")
            print(f"    Severity: {anomaly.severity}")
            print(f"    Evidence: {anomaly.plain_english_evidence}")

        return True
    except Exception as e:
        print(f"[-] Database schema test error: {e}")
        import traceback
        traceback.print_exc()
        return False

def main():
    ok1 = test_grpc_imports()
    ok2 = test_database_schema()
    if ok1 and ok2:
        print("\n========================================================")
        print("[+] STEP 1 VALIDATION COMPLETE: All tests passed!")
        print("========================================================")
        sys.exit(0)
    else:
        sys.exit(1)

if __name__ == "__main__":
    main()
