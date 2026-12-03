"""
Verification Suite for Phase 3:
1. In-process LocalCollectorService functionality (Telemetry, WinEvents, FIM, Monitors).
2. Standalone in-process dispatching to event_queue without external gRPC loopbacks.
3. Direct local response action execution on the host machine.
4. Local computer identity attribution (EP-LOCAL-<HOSTNAME>).
"""
import sys
import json
import asyncio
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT_DIR))

async def test_standalone_collector_service():
    print("[*] 1. Initializing in-process LocalCollectorService...")
    from backend.app.config import settings, DeploymentMode
    from backend.app.engine.local_collector import LocalCollectorService
    from backend.app.engine.queue import event_queue

    collector = LocalCollectorService()
    assert collector.endpoint_id == settings.LOCAL_ENDPOINT_ID
    assert collector.hostname == settings.LOCAL_HOSTNAME
    print(f"[+] Initialized LocalCollectorService for endpoint: {collector.endpoint_id} ({collector.hostname})")

    # 2. Test direct native telemetry harvest
    print("[*] 2. Testing native OS telemetry harvest...")
    tel = collector.telemetry.collect()
    assert tel["cpu_percent"] >= 0.0
    assert tel["ram_percent"] > 0.0
    assert tel["process_count"] > 0
    assert "firewall_enabled" in tel
    assert "defender_enabled" in tel
    print(f"[+] Genuine Telemetry Harvested: CPU={tel['cpu_percent']}%, RAM={tel['ram_percent']}%, "
          f"Processes={tel['process_count']}, User='{tel['logged_in_user']}'")

    # 3. Test genuine FIM directory scan
    print("[*] 3. Testing genuine FIM directory inspection...")
    fim_events = collector.fim.scan_for_changes()
    print(f"[+] FIM scan completed. Events detected: {len(fim_events)}")

    # 4. Test local response action execution (No gRPC required)
    print("[*] 4. Testing local response action execution on local endpoint...")
    action_res = collector.execute_local_action("LIST_PROCESSES", {})
    assert action_res["success"] is True
    assert action_res["exit_code"] == 0
    procs = json.loads(action_res["output"])
    assert len(procs) > 0
    print(f"[+] Successfully executed LIST_PROCESSES locally: Retrieved {len(procs)} active OS processes.")

    # 5. Test ControlManager local dispatch routing
    print("[*] 5. Testing ControlManager direct routing to local collector...")
    from backend.app.control.manager import ControlManager
    from backend.app.database import SessionLocal, init_db
    from backend.app.models.endpoint import Endpoint

    init_db()
    with SessionLocal() as db:
        # Ensure local endpoint exists
        if not db.query(Endpoint).filter_by(id=settings.LOCAL_ENDPOINT_ID).first():
            db.add(Endpoint(
                id=settings.LOCAL_ENDPOINT_ID,
                hostname=settings.LOCAL_HOSTNAME,
                ip_address="127.0.0.1",
                status="ONLINE",
            ))
            db.commit()

    cmd_record = await ControlManager.dispatch_command(
        endpoint_id=settings.LOCAL_ENDPOINT_ID,
        command_type="LIST_PROCESSES",
        parameters={},
        issued_by="STANDALONE_SOC_TEST",
    )
    assert cmd_record.status == "EXECUTED"
    assert cmd_record.exit_code == 0
    print(f"[+] ControlManager successfully dispatched and executed local command: Status={cmd_record.status}, ID={cmd_record.id}")

    # 6. Test In-Process lifecycle and event queue ingestion
    print("[*] 6. Testing local collector background loop lifecycle...")
    start_qsize = event_queue.qsize()
    await collector.start()
    assert collector.running is True
    assert collector.collector_status == "RUNNING"
    print(f"[+] Local collector started in background. Awaiting harvest cycle (2 seconds)...")
    await asyncio.sleep(2)

    await collector.stop()
    assert collector.running is False
    assert collector.collector_status == "STOPPED"
    end_qsize = event_queue.qsize()
    print(f"[+] Local collector stopped gracefully. IngestionQueue items added: {end_qsize - start_qsize}")

    return True

def main():
    print("\n========================================================")
    print("PHASE 3 VALIDATION: STANDALONE LOCAL COLLECTOR & WORKFLOW")
    print("========================================================\n")
    try:
        ok = asyncio.run(test_standalone_collector_service())
        if ok:
            print("\n========================================================")
            print("[+] PHASE 3 VALIDATION COMPLETE: ALL TESTS PASSED!")
            print("========================================================\n")
            sys.exit(0)
    except Exception as e:
        print(f"\n[-] PHASE 3 VALIDATION FAILED: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)

if __name__ == "__main__":
    main()
