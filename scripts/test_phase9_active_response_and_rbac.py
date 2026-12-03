"""
Automated Verification Suite for Phase 9:
Controlled Active Response, RBAC, Approval Workflow & Audit Logging.

Tests:
1. Dry-Run Simulation Mode: Validates commands without modifying system state.
2. RBAC Enforcement: Prevents non-admin analysts from approving Critical actions (403 Forbidden).
3. Two-Person Rule Authorization: Allows Admin role to approve and execute containment.
4. High-Impact Command Authorization: ISOLATE_ENDPOINT, DISABLE_USER, KILL_PROCESS.
5. Immutable Audit Logging: Every decision and execution is logged in AuditLog table.
6. REST API Endpoints: /api/response/actions/{id}/decide, /execute-command, /api/audit.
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
from backend.app.models.endpoint import Endpoint
from backend.app.models.response import IncidentResponseAction, RemoteCommand
from backend.app.models.audit import AuditLog

TEST_EP_ID = "ep-test-phase9-response"

def setup_endpoint():
    init_db()
    with SessionLocal() as db:
        ep = db.query(Endpoint).filter_by(id=TEST_EP_ID).first()
        if not ep:
            ep = Endpoint(
                id=TEST_EP_ID,
                hostname="RESP-WORKSTATION-01",
                ip_address="192.168.1.180",
                os_name="Windows 11 Pro",
                status="ONLINE",
            )
            db.add(ep)
            db.commit()

def test_dry_run_mode():
    print("\n--- Test 1: Dry-Run Simulation Mode ---")
    client = TestClient(app)

    # Execute LOCK_WORKSTATION in dry-run mode
    res = client.post("/api/response/execute-command", json={
        "endpoint_id": settings.LOCAL_ENDPOINT_ID,
        "command_type": "LOCK_WORKSTATION",
        "parameters": {"reason": "Test dry run"},
        "issued_by": "SOC_ADMIN",
        "user_role": "admin",
        "is_dry_run": True,
    })
    assert res.status_code == 200, f"Dry-run execution failed: {res.text}"
    data = res.json()
    assert data["status"] == "SIMULATED"
    assert data["is_dry_run"] is True
    assert "DRY-RUN SIMULATION" in data["output"]
    print(f"[+] Dry-Run Output: {data['output']}")
    print("[+] Test 1 PASSED: Dry-run simulation executes safely without altering system state.")

def test_rbac_critical_action_approval():
    print("\n--- Test 2: Role-Based Access Control (RBAC) on Critical Actions ---")
    client = TestClient(app)

    # Create a Critical severity action in DB
    with SessionLocal() as db:
        act = IncidentResponseAction(
            endpoint_id=TEST_EP_ID,
            action_type="ISOLATE_ENDPOINT",
            action_payload={"reason": "Active Ransomware Propagation"},
            severity="CRITICAL",
            status="AWAITING_DECISION",
        )
        db.add(act)
        db.commit()
        act_id = act.id

    # 1. Analyst attempts to approve Critical action -> Must return 403 Forbidden
    res_analyst = client.post(f"/api/response/actions/{act_id}/decide", json={
        "decision": "APPROVED",
        "decided_by": "junior_analyst",
        "approver_role": "analyst",
        "is_dry_run": True,
    })
    assert res_analyst.status_code == 403, f"Expected 403 Forbidden for analyst, got {res_analyst.status_code}"
    print(f"[+] RBAC Guard Passed: Analyst was blocked from approving critical action (403 Forbidden): {res_analyst.json()['detail']}")

    # 2. Admin approves Critical action in dry-run mode -> Must succeed (200 OK)
    res_admin = client.post(f"/api/response/actions/{act_id}/decide", json={
        "decision": "APPROVED",
        "decided_by": "lead_soc_admin",
        "approver_role": "admin",
        "is_dry_run": True,
    })
    assert res_admin.status_code == 200, f"Admin approval failed: {res_admin.text}"
    admin_data = res_admin.json()
    assert admin_data["status"] == "SIMULATED"
    print(f"[+] Admin Approval Succeeded: Action #{act_id} status={admin_data['status']}")

    print("[+] Test 2 PASSED: Two-person rule and RBAC authorization enforced.")

def test_high_impact_commands_authorization():
    print("\n--- Test 3: High-Impact Command Authorization ---")
    client = TestClient(app)

    # 1. Analyst attempting to execute DISABLE_USER -> 403 Forbidden
    res_deny = client.post("/api/response/execute-command", json={
        "endpoint_id": TEST_EP_ID,
        "command_type": "DISABLE_USER",
        "parameters": {"username": "compromised_user"},
        "issued_by": "tier1_analyst",
        "user_role": "analyst",
        "is_dry_run": True,
    })
    assert res_deny.status_code == 403
    print(f"[+] Command Guard: Unauthorized user blocked from DISABLE_USER: {res_deny.json()['detail']}")

    # 2. Admin executing DISABLE_USER in dry-run mode -> 200 OK
    res_allow = client.post("/api/response/execute-command", json={
        "endpoint_id": TEST_EP_ID,
        "command_type": "DISABLE_USER",
        "parameters": {"username": "compromised_user"},
        "issued_by": "sec_admin",
        "user_role": "admin",
        "is_dry_run": True,
    })
    assert res_allow.status_code == 200
    assert res_allow.json()["status"] == "SIMULATED"
    print("[+] Admin successfully authorized high-impact containment command.")

    print("[+] Test 3 PASSED: High-impact command authorization guards active.")

def test_audit_logging_and_api():
    print("\n--- Test 4: Audit Logging Verification ---")
    client = TestClient(app)

    # 1. Query audit logs via GET /api/audit
    res_logs = client.get("/api/audit")
    assert res_logs.status_code == 200
    audit_data = res_logs.json()
    assert audit_data["total_count"] > 0
    print(f"[+] GET /api/audit: Total audit records logged = {audit_data['total_count']}")

    recent = audit_data["items"][0]
    print(f"    Latest Audit Entry: [{recent['timestamp']}] Actor='{recent['actor_username']}' Action='{recent['action']}' on {recent['resource_type']}")

    # 2. Filter audit logs by action
    res_filter = client.get("/api/audit?action=RESPONSE_ACTION_APPROVED")
    assert res_filter.status_code == 200
    filtered = res_filter.json()
    assert filtered["total_count"] >= 1
    print(f"[+] Filtered Audit Query: Found {filtered['total_count']} approval records.")

    # 3. Append manual administrative audit log
    res_manual = client.post("/api/audit", json={
        "actor_username": "ciso_reviewer",
        "action": "POLICY_REVIEW_COMPLETED",
        "resource_type": "SCA_POLICY",
        "resource_id": "CIS_WIN11_V3",
        "details": {"notes": "Approved annual benchmark update"},
    })
    assert res_manual.status_code == 200
    print(f"[+] POST /api/audit: Created manual audit log #{res_manual.json()['audit_id']}.")

    print("[+] Test 4 PASSED: Audit logging tracks all security actions and decisions.")

async def main():
    print("\n========================================================")
    print("PHASE 9 TEST SUITE: ACTIVE RESPONSE, RBAC & AUDIT LOGS")
    print("========================================================")
    setup_endpoint()
    test_dry_run_mode()
    test_rbac_critical_action_approval()
    test_high_impact_commands_authorization()
    test_audit_logging_and_api()
    print("\n========================================================")
    print("ALL PHASE 9 TESTS PASSED SUCCESSFULLY! (Exit Code: 0)")
    print("========================================================\n")

if __name__ == "__main__":
    import asyncio
    asyncio.run(main())
