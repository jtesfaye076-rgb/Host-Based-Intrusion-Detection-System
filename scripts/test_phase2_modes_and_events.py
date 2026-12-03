"""
Verification Suite for Phase 2:
1. Deployment Mode Configuration and Validation.
2. Preflight Diagnostics Subsystem.
3. Common Event Model Persistence and Ingestion Pipeline.
4. System Management REST API Endpoints.
"""
import sys
import uuid
from pathlib import Path
from datetime import datetime, timezone

ROOT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT_DIR))

def test_deployment_mode_config():
    print("[*] 1. Testing Deployment Mode configuration...")
    from backend.app.config import DeploymentMode, settings
    assert DeploymentMode.STANDALONE == "standalone"
    assert DeploymentMode.SERVER == "server"
    assert DeploymentMode.AGENT == "agent"
    assert DeploymentMode.HYBRID == "hybrid"
    print(f"[+] Loaded active deployment mode: {settings.DEPLOYMENT_MODE.value.upper()}")
    print(f"[+] Local hostname: {settings.LOCAL_HOSTNAME}")
    print(f"[+] Local endpoint ID: {settings.LOCAL_ENDPOINT_ID}")
    return True

def test_preflight_diagnostics():
    print("[*] 2. Testing Pre-Flight Diagnostics system...")
    from backend.app.preflight import run_preflight_checks, DeploymentMode
    
    # Test standalone mode checks
    report_standalone = run_preflight_checks(DeploymentMode.STANDALONE)
    assert report_standalone["deployment_mode"] == "STANDALONE"
    assert len(report_standalone["checks"]) >= 6
    assert "overall_status" in report_standalone
    print(f"[+] Standalone preflight passed. Overall status: {report_standalone['overall_status']}")

    # Test server mode checks
    report_server = run_preflight_checks(DeploymentMode.SERVER)
    assert report_server["deployment_mode"] == "SERVER"
    print(f"[+] Server preflight passed. Overall status: {report_server['overall_status']}")
    return True

def test_common_event_model():
    print("[*] 3. Testing Common Event Model schema and database persistence...")
    from backend.app.database import SessionLocal, init_db
    from backend.app.models.common_event import CommonSecurityEvent
    from backend.app.models.endpoint import Endpoint

    init_db()
    with SessionLocal() as db:
        test_ep_id = f"EP-TEST-{uuid.uuid4().hex[:6].upper()}"
        ep = Endpoint(
            id=test_ep_id,
            hostname="TEST-WORKSTATION",
            ip_address="192.168.1.50",
            os_name="Windows 11 Enterprise",
            status="ONLINE",
        )
        db.add(ep)
        db.commit()

        # Create normalized common security event
        event = CommonSecurityEvent(
            endpoint_id=test_ep_id,
            hostname="TEST-WORKSTATION",
            collector="WIN_EVENT",
            source="Microsoft-Windows-Security-Auditing",
            category="AUTHENTICATION",
            event_type="LOGON_FAILURE",
            severity="HIGH",
            event_timestamp=datetime.now(timezone.utc),
            username="analyst_test",
            source_ip="10.0.0.99",
            data={
                "LogonType": "3",
                "SubStatus": "0xC000006A",
                "FailureReason": "Unknown user name or bad password",
            },
            collection_status="SUCCESS",
        )
        db.add(event)
        db.commit()

        # Query back and verify all fields
        retrieved = db.query(CommonSecurityEvent).filter_by(id=event.id).first()
        assert retrieved is not None
        assert retrieved.endpoint_id == test_ep_id
        assert retrieved.collector == "WIN_EVENT"
        assert retrieved.category == "AUTHENTICATION"
        assert retrieved.severity == "HIGH"
        assert retrieved.username == "analyst_test"
        assert retrieved.source_ip == "10.0.0.99"
        assert retrieved.data.get("LogonType") == "3"

        print(f"[+] Successfully inserted and retrieved CommonSecurityEvent (ID: {retrieved.id})")
        print(f"    Collector: {retrieved.collector} | Type: {retrieved.event_type} | Severity: {retrieved.severity}")
        print(f"    Endpoint:  {retrieved.endpoint_id} | Host: {retrieved.hostname}")
        print(f"    Payload:   {retrieved.data}")

        # Clean up test event and endpoint
        db.delete(retrieved)
        db.delete(ep)
        db.commit()

    return True

def test_system_router_endpoints():
    print("[*] 4. Testing System API router via FastAPI TestClient...")
    try:
        from fastapi.testclient import TestClient
        from backend.app.main import app

        client = TestClient(app)
        
        # Test mode endpoint
        res = client.get("/api/system/mode")
        assert res.status_code == 200, f"Expected 200, got {res.status_code}: {res.text}"
        data = res.json()
        assert "deployment_mode" in data
        assert "local_hostname" in data
        assert "local_endpoint_id" in data
        print(f"[+] GET /api/system/mode: Mode={data['deployment_mode']}, LocalID={data['local_endpoint_id']}")

        # Test preflight endpoint
        res_pf = client.get("/api/system/preflight")
        assert res_pf.status_code == 200
        pf_data = res_pf.json()
        assert "checks" in pf_data
        print(f"[+] GET /api/system/preflight: {len(pf_data['checks'])} checks evaluated, Overall={pf_data['overall_status']}")

        # Test common events ingestion endpoint
        event_payload = {
            "collector": "FIM",
            "source": "FIM_INTEGRITY_WATCHER",
            "category": "INTEGRITY",
            "event_type": "FILE_MODIFIED",
            "severity": "CRITICAL",
            "file_path": "C:\\Windows\\System32\\drivers\\etc\\hosts",
            "sha256_hash": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            "data": {"unified_diff": "+ 10.0.0.1 malicious-site.com"},
            "collection_status": "SUCCESS",
        }
        res_ingest = client.post("/api/system/events", json=event_payload)
        assert res_ingest.status_code == 200, f"Expected 200, got {res_ingest.status_code}: {res_ingest.text}"
        print(f"[+] POST /api/system/events: {res_ingest.json()}")

        # Test listing common events endpoint
        res_list = client.get("/api/system/events?collector=FIM")
        assert res_list.status_code == 200
        print(f"[+] GET /api/system/events?collector=FIM: Successfully queried events list.")

        return True
    except Exception as e:
        print(f"[-] TestClient error: {e}")
        import traceback
        traceback.print_exc()
        return False

def main():
    print("\n========================================================")
    print("PHASE 2 VALIDATION: DEPLOYMENT MODES & COMMON EVENT MODEL")
    print("========================================================\n")
    ok1 = test_deployment_mode_config()
    ok2 = test_preflight_diagnostics()
    ok3 = test_common_event_model()
    ok4 = test_system_router_endpoints()

    if ok1 and ok2 and ok3 and ok4:
        print("\n========================================================")
        print("[+] PHASE 2 VALIDATION COMPLETE: ALL TESTS PASSED!")
        print("========================================================\n")
        sys.exit(0)
    else:
        print("\n[-] PHASE 2 VALIDATION FAILED!")
        sys.exit(1)

if __name__ == "__main__":
    main()
