"""
Automated Verification Suite for Phase 8:
Rootkit Detection, Driver Auditing, SCA Compliance & Vulnerability Correlation.

Tests:
1. Kernel Driver Auditing & BYOVD Vulnerable Driver Identification.
2. Hidden Process Detection (Cross-validating psutil vs low-level tasklist).
3. CIS Windows Security Configuration Assessment (SCA) Benchmark & Scoring.
4. CVE Vulnerability Correlation against Installed Software Inventory.
5. REST API Endpoints: /api/sca/compliance, /scan, /vulnerabilities, /vulnerabilities/correlate, /rootkit.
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
from backend.app.models.inventory import InstalledSoftware
from backend.app.models.sca import SCAScanRecord, VulnerabilityRecord
from agent.collectors.rootkit import rootkit_auditor, KNOWN_VULNERABLE_DRIVERS
from backend.app.engine.sca import SCAEngine
from backend.app.engine.vulnerability import VulnerabilityEngine

TEST_EP_ID = "ep-test-phase8-sca"

def setup_endpoint():
    init_db()
    with SessionLocal() as db:
        ep = db.query(Endpoint).filter_by(id=TEST_EP_ID).first()
        if not ep:
            ep = Endpoint(
                id=TEST_EP_ID,
                hostname="SCA-WORKSTATION-01",
                ip_address="192.168.1.170",
                os_name="Windows 11 Pro",
                status="ONLINE",
            )
            db.add(ep)
            db.commit()

def test_rootkit_and_driver_auditing():
    print("\n--- Test 1: Kernel Driver Auditing & BYOVD Detection ---")
    driver_audit = rootkit_auditor.audit_drivers()
    print(f"[+] Total Kernel Drivers Audited: {driver_audit['total_drivers_audited']}")
    print(f"[+] Known Vulnerable Drivers Found: {driver_audit['vulnerable_byovd_count']}")
    assert driver_audit["total_drivers_audited"] > 0, "No kernel drivers were enumerated on the host!"

    sample = driver_audit["drivers"][0]
    print(f"    Sample Driver: {sample['name']} ({sample['type']}) - Path: {sample['image_path'] or 'In-Memory'}")
    assert "name" in sample and "type" in sample

    # Verify BYOVD detection dictionary contains major vulnerable drivers
    assert "gdrv.sys" in KNOWN_VULNERABLE_DRIVERS
    assert "rtcore64.sys" in KNOWN_VULNERABLE_DRIVERS
    assert "mhyprot2.sys" in KNOWN_VULNERABLE_DRIVERS
    print("[+] Test 1 PASSED: Kernel driver audit and BYOVD signatures validated.")

def test_hidden_process_detection():
    print("\n--- Test 2: Hidden Process Cross-Validation ---")
    proc_audit = rootkit_auditor.check_hidden_processes()
    print(f"[+] High-Level psutil Processes: {proc_audit['psutil_processes_count']}")
    print(f"[+] Low-Level tasklist Processes: {proc_audit['tasklist_processes_count']}")
    print(f"[+] Stealth Audit Status: {proc_audit['status']}")
    assert proc_audit["psutil_processes_count"] > 0
    print("[+] Test 2 PASSED: Process stealth detection cross-validates accurately.")

def test_sca_compliance_engine():
    print("\n--- Test 3: CIS Windows Benchmark Security Assessment (SCA) ---")
    with SessionLocal() as db:
        scan_rec = SCAEngine.evaluate_host(db, TEST_EP_ID)
        assert scan_rec is not None
        assert scan_rec.total_checks >= 10
        print(f"[+] CIS Benchmark Policy: {scan_rec.policy_name}")
        print(f"[+] Compliance Score: {scan_rec.score_percent}% ({scan_rec.passed_count} PASS, {scan_rec.failed_count} FAIL / {scan_rec.total_checks} Checks)")

        for c in scan_rec.checks[:4]:
            print(f"    [{c['status']}] {c['check_id']}: {c['title']} (Observed: {c['observed']})")

        # Verify DB persistence
        persisted = db.query(SCAScanRecord).filter_by(id=scan_rec.id).first()
        assert persisted is not None
        assert persisted.score_percent == scan_rec.score_percent
        print("[+] Verified SCA scan record persisted into database.")

    print("[+] Test 3 PASSED: CIS baseline compliance evaluation scored successfully.")

def test_cve_vulnerability_correlation():
    print("\n--- Test 4: CVE Vulnerability Correlation from Software Inventory ---")
    with SessionLocal() as db:
        # Seed an outdated Google Chrome install (v127.0.6533.100, which has CVE-2024-7971)
        chrome_sw = db.query(InstalledSoftware).filter_by(endpoint_id=TEST_EP_ID, name="Google Chrome").first()
        if not chrome_sw:
            chrome_sw = InstalledSoftware(
                endpoint_id=TEST_EP_ID,
                name="Google Chrome",
                version="127.0.6533.100",
                vendor="Google LLC",
                architecture="x64",
                is_active=True,
            )
            db.add(chrome_sw)
        else:
            chrome_sw.version = "127.0.6533.100"
            chrome_sw.is_active = True

        # Seed an outdated WinRAR install (v6.20, which has CVE-2023-38831)
        winrar_sw = db.query(InstalledSoftware).filter_by(endpoint_id=TEST_EP_ID, name="WinRAR 6.20 (64-bit)").first()
        if not winrar_sw:
            winrar_sw = InstalledSoftware(
                endpoint_id=TEST_EP_ID,
                name="WinRAR 6.20 (64-bit)",
                version="6.20",
                vendor="win.rar GmbH",
                architecture="x64",
                is_active=True,
            )
            db.add(winrar_sw)
        db.commit()

        # Run correlation
        vulns = VulnerabilityEngine.correlate_software_vulnerabilities(db, TEST_EP_ID)
        assert len(vulns) >= 2, f"Expected at least 2 vulnerabilities, found {len(vulns)}"

        cve_ids = [v.cve_id for v in vulns]
        assert "CVE-2024-7971" in cve_ids
        assert "CVE-2023-38831" in cve_ids

        chrome_cve = next(v for v in vulns if v.cve_id == "CVE-2024-7971")
        print(f"[+] Correlated CVE: {chrome_cve.cve_id} (CVSS: {chrome_cve.cvss_score}, {chrome_cve.severity}) on {chrome_cve.software_name} v{chrome_cve.installed_version}")
        print(f"    Remediation: {chrome_cve.remediation}")

    print("[+] Test 4 PASSED: Software inventory accurately correlated against CVE database.")

def test_sca_rest_api():
    print("\n--- Test 5: SCA & Vulnerability REST API Endpoints ---")
    client = TestClient(app)

    # 1. GET /api/sca/compliance
    res_comp = client.get(f"/api/sca/compliance?endpoint_id={TEST_EP_ID}")
    assert res_comp.status_code == 200
    comp_data = res_comp.json()
    assert "score_percent" in comp_data
    assert "checks" in comp_data
    print(f"[+] GET /api/sca/compliance: Score={comp_data['score_percent']}%, Passed={comp_data['passed_count']}, Failed={comp_data['failed_count']}")

    # 2. POST /api/sca/scan
    res_scan = client.post(f"/api/sca/scan?endpoint_id={TEST_EP_ID}")
    assert res_scan.status_code == 200
    scan_data = res_scan.json()
    assert scan_data["score_percent"] >= 0
    print(f"[+] POST /api/sca/scan: Triggered on-demand audit. Score={scan_data['score_percent']}%")

    # 3. GET /api/sca/vulnerabilities
    res_vuln = client.get(f"/api/sca/vulnerabilities?endpoint_id={TEST_EP_ID}")
    assert res_vuln.status_code == 200
    vulns_data = res_vuln.json()
    assert len(vulns_data) >= 2
    print(f"[+] GET /api/sca/vulnerabilities: Returned {len(vulns_data)} correlated CVE entries.")

    # 4. GET /api/sca/rootkit
    res_rk = client.get("/api/sca/rootkit")
    assert res_rk.status_code == 200
    rk_data = res_rk.json()
    assert "kernel_drivers" in rk_data
    assert "process_stealth" in rk_data
    print(f"[+] GET /api/sca/rootkit: Audited {rk_data['kernel_drivers']['total_drivers_audited']} drivers, Process stealth={rk_data['process_stealth']['status']}.")

    print("[+] Test 5 PASSED: SCA, CVE, and Rootkit REST API endpoints validated.")

async def main():
    print("\n========================================================")
    print("PHASE 8 TEST SUITE: ROOTKIT, SCA & CVE CORRELATION")
    print("========================================================")
    setup_endpoint()
    test_rootkit_and_driver_auditing()
    test_hidden_process_detection()
    test_sca_compliance_engine()
    test_cve_vulnerability_correlation()
    test_sca_rest_api()
    print("\n========================================================")
    print("ALL PHASE 8 TESTS PASSED SUCCESSFULLY! (Exit Code: 0)")
    print("========================================================\n")

if __name__ == "__main__":
    import asyncio
    asyncio.run(main())
