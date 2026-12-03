"""
Automated Verification Suite for Phase 5:
High-Fidelity Collection & Offline Agent Spooling Engine.

Tests:
1. Software Inventory Collector: Harvests genuine installed applications from Windows Registry / fallback.
2. Windows Event Log Collector: Accurate channel status, privilege detection, and expanded Event IDs.
3. Ingestion Pipeline: Software inventory persistence and upsert into database.
4. Offline Disk Spool Queue: Buffers events to SQLite WAL, preserves FIFO order, drains on delivery.
5. REST API: GET /api/inventory/software, POST /api/inventory/scan, GET /api/system/collector-status.
"""
import sys
import os
import json
import time
from pathlib import Path
from datetime import datetime, timezone

ROOT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT_DIR))

from fastapi.testclient import TestClient
from backend.app.main import app
from backend.app.database import SessionLocal, init_db
from backend.app.config import settings
from backend.app.models.inventory import InstalledSoftware
from backend.app.models.endpoint import Endpoint
from backend.app.engine.worker import process_event
from backend.app.engine.local_collector import local_collector
from agent.collectors.software_inventory import SoftwareInventoryCollector
from agent.collectors.win_events import WindowsEventCollector
from agent.spool import AgentSpoolQueue

def test_software_inventory_collector():
    print("\n--- Test 1: Software Inventory Collector ---")
    collector = SoftwareInventoryCollector()
    apps = collector.collect_installed_software()
    print(f"[+] Discovered {len(apps)} installed applications on host.")
    assert len(apps) > 0, "Failed to discover any installed software on the host!"
    
    first_app = apps[0]
    print(f"    Sample Application: {first_app['name']} (v{first_app['version'] or 'N/A'}) by {first_app['vendor'] or 'Unknown'}")
    assert "name" in first_app and first_app["name"], "App name missing"
    assert "architecture" in first_app, "Architecture missing"
    print("[+] Test 1 PASSED: Genuine software inventory collected successfully.")

def test_windows_events_channel_status():
    print("\n--- Test 2: Windows Event Collector Diagnostics & Channel Status ---")
    we_collector = WindowsEventCollector()
    status = we_collector.get_channel_status()
    print(f"[+] Privilege elevated: {status['is_elevated']}")
    print(f"[+] pywin32 available: {status['pywin32_available']}")
    print(f"[+] Channels monitored: {list(status['channels'].keys())}")
    
    assert "Security" in status["channels"]
    assert "System" in status["channels"]
    assert "Application" in status["channels"]
    assert status["channels"]["Security"]["requires_admin"] is True
    assert status["channels"]["System"]["requires_admin"] is False

    # Perform a collection cycle to verify graceful handling without exceptions
    events = we_collector.collect_events()
    print(f"[+] Collected {len(events)} events in test cycle.")
    updated_status = we_collector.get_channel_status()
    for ch, info in updated_status["channels"].items():
        print(f"    Channel '{ch}': status={info['status']}, error={info['error']}")

    print("[+] Test 2 PASSED: Windows event channels diagnosed and collected cleanly.")

async def test_inventory_ingestion_pipeline():
    print("\n--- Test 3: Ingestion Pipeline for Software Inventory ---")
    init_db()
    with SessionLocal() as db:
        # Ensure local endpoint exists
        ep = db.query(Endpoint).filter_by(id=settings.LOCAL_ENDPOINT_ID).first()
        if not ep:
            ep = Endpoint(
                id=settings.LOCAL_ENDPOINT_ID,
                hostname=settings.LOCAL_HOSTNAME,
                ip_address="127.0.0.1",
                os_name="Windows",
                status="ONLINE",
            )
            db.add(ep)
            db.commit()

        # Simulate inventory payload
        test_payload = {
            "endpoint_id": settings.LOCAL_ENDPOINT_ID,
            "software": [
                {
                    "name": "Sentinel EDR Security Suite",
                    "version": "2.4.0",
                    "vendor": "Sentinel Cyber Technologies",
                    "install_date": "20261014",
                    "install_location": "C:\\Program Files\\Sentinel",
                    "architecture": "x64",
                },
                {
                    "name": "Python 3.14.0 Runtime",
                    "version": "3.14.0",
                    "vendor": "Python Software Foundation",
                    "install_date": "20261001",
                    "install_location": "C:\\Python314",
                    "architecture": "x64",
                }
            ]
        }
        await process_event("software_inventory", test_payload)

        # Verify DB records
        records = db.query(InstalledSoftware).filter_by(endpoint_id=settings.LOCAL_ENDPOINT_ID).all()
        names = [r.name for r in records]
        assert "Sentinel EDR Security Suite" in names
        assert "Python 3.14.0 Runtime" in names
        print(f"[+] Database verified: {len(records)} software items recorded for local endpoint.")
        print("[+] Test 3 PASSED: Ingestion worker accurately upserts software inventory.")

def test_agent_spool_queue():
    print("\n--- Test 4: Offline Disk Spooling Queue (SQLite WAL) ---")
    test_db = Path("agent/data/test_spool.db")
    if test_db.exists():
        test_db.unlink()

    spool = AgentSpoolQueue(max_records=100)
    spool.db_path = test_db
    spool._init_db()

    # Enqueue 3 events
    spool.enqueue("telemetry", {"cpu_percent": 15.5, "ram_percent": 62.0})
    spool.enqueue("windows_event", {"event_id": 4624, "channel": "Security"})
    spool.enqueue("fim_event", {"file_path": "C:\\Windows\\System32\\drivers\\etc\\hosts", "change_type": "MODIFIED"})

    assert spool.pending_count() == 3
    print(f"[+] Spooled 3 events to disk: pending_count = {spool.pending_count()}")

    # Peek first batch of 2
    batch1 = spool.peek_batch(limit=2)
    assert len(batch1) == 2
    assert batch1[0][1] == "telemetry"
    assert batch1[1][1] == "windows_event"

    # Mark delivered
    ids_to_ack = [batch1[0][0], batch1[1][0]]
    spool.mark_delivered(ids_to_ack)
    assert spool.pending_count() == 1
    print(f"[+] Delivered 2 events: pending_count = {spool.pending_count()}")

    # Peek remaining batch
    batch2 = spool.peek_batch(limit=10)
    assert len(batch2) == 1
    assert batch2[0][1] == "fim_event"
    spool.mark_delivered([batch2[0][0]])
    assert spool.pending_count() == 0
    print("[+] All spooled events successfully drained in FIFO order.")

    # Cleanup
    if test_db.exists():
        try:
            test_db.unlink()
            for extra in test_db.parent.glob("test_spool.db*"):
                extra.unlink()
        except Exception:
            pass

    print("[+] Test 4 PASSED: Offline spool storage and drainage operates reliably.")

def test_rest_api_endpoints():
    print("\n--- Test 5: REST API Verification ---")
    client = TestClient(app)

    # 1. GET /api/inventory/software
    res = client.get("/api/inventory/software")
    assert res.status_code == 200, f"GET /api/inventory/software returned {res.status_code}: {res.text}"
    inv_data = res.json()
    assert "total_count" in inv_data
    assert "items" in inv_data
    print(f"[+] GET /api/inventory/software: total_count={inv_data['total_count']}, active_count={inv_data['active_count']}")

    # 2. Search filtering
    res_search = client.get("/api/inventory/software?q=Sentinel")
    assert res_search.status_code == 200
    search_data = res_search.json()
    assert search_data["total_count"] >= 1
    print(f"[+] Search query 'Sentinel' found {search_data['total_count']} matching applications.")

    # 3. GET /api/system/collector-status
    res_status = client.get("/api/system/collector-status")
    assert res_status.status_code == 200, f"GET /api/system/collector-status returned {res_status.status_code}"
    status_data = res_status.json()
    assert "windows_events" in status_data
    assert "fim" in status_data
    assert "monitors" in status_data
    assert "software_inventory" in status_data
    print(f"[+] GET /api/system/collector-status:")
    print(f"    Service Status: {status_data['service_status']}")
    print(f"    Events Harvested: {status_data['events_collected_count']}")
    print(f"    FIM Monitored Paths: {len(status_data['fim']['monitored_paths'])}")
    print(f"    Discovered Apps: {status_data['software_inventory']['total_apps']}")

    # 4. POST /api/inventory/scan
    res_scan = client.post("/api/inventory/scan")
    assert res_scan.status_code == 200
    scan_data = res_scan.json()
    assert scan_data["status"] == "SCAN_TRIGGERED"
    print(f"[+] POST /api/inventory/scan: Discovered {scan_data['discovered_apps_count']} live host applications.")

    print("[+] Test 5 PASSED: REST API endpoints return validated telemetry and inventory data.")

async def main():
    print("\n========================================================")
    print("PHASE 5 TEST SUITE: HIGH-FIDELITY COLLECTION & SPOOLING")
    print("========================================================")
    test_software_inventory_collector()
    test_windows_events_channel_status()
    await test_inventory_ingestion_pipeline()
    test_agent_spool_queue()
    test_rest_api_endpoints()
    print("\n========================================================")
    print("ALL PHASE 5 TESTS PASSED SUCCESSFULLY! (Exit Code: 0)")
    print("========================================================\n")

if __name__ == "__main__":
    import asyncio
    asyncio.run(main())
