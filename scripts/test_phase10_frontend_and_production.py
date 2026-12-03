"""
Phase 10 Automated Verification Test:
Frontend SOC Dashboard (Dark Mode Wazuh-Style Architecture), Packaging & Deployment Readiness.
"""
import sys
from pathlib import Path

# Add project root to path
ROOT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT_DIR))

from fastapi.testclient import TestClient
from backend.app.config import settings, DeploymentMode
from backend.app.preflight import run_preflight_checks

def test_phase10_frontend_assets():
    print("[*] Test 1: Verifying frontend distribution bundle and backend static deployment...")
    dist_html = ROOT_DIR / "frontend" / "dist" / "index.html"
    static_html = ROOT_DIR / "backend" / "app" / "static" / "index.html"
    static_assets = ROOT_DIR / "backend" / "app" / "static" / "assets"

    assert dist_html.exists(), f"Frontend dist index.html missing at {dist_html}"
    assert static_html.exists(), f"Backend static index.html missing at {static_html}"
    assert static_assets.exists() and static_assets.is_dir(), f"Static assets directory missing at {static_assets}"

    asset_files = list(static_assets.glob("*"))
    assert len(asset_files) >= 2, f"Expected JS and CSS bundles in {static_assets}, found {len(asset_files)}"
    print(f"    [+] Static bundle verified: {len(asset_files)} asset files deployed.")

def test_phase10_static_serving():
    print("[*] Test 2: Verifying FastAPI root and asset delivery via TestClient...")
    from backend.app.main import app
    client = TestClient(app)

    # 1. Root HTML
    res = client.get("/")
    assert res.status_code == 200, f"Expected 200 OK from GET /, got {res.status_code}"
    assert "<!doctype html>" in res.text.lower() or "<html" in res.text.lower(), "Root route did not return HTML"
    print("    [+] GET / returns compiled SPA index.html.")

    # 2. Assets verification
    static_assets = ROOT_DIR / "backend" / "app" / "static" / "assets"
    for asset in static_assets.glob("*.js"):
        asset_url = f"/assets/{asset.name}"
        res_asset = client.get(asset_url)
        assert res_asset.status_code == 200, f"Failed to load asset {asset_url}: {res_asset.status_code}"
        print(f"    [+] Successfully fetched asset {asset_url} ({len(res_asset.content)} bytes).")
        break

def test_phase10_frontend_api_endpoints():
    print("[*] Test 3: Verifying all frontend SOC dashboard API contracts...")
    from backend.app.main import app
    client = TestClient(app)

    # 1. System Mode
    res_mode = client.get("/api/system/mode")
    assert res_mode.status_code == 200
    mode_data = res_mode.json()
    assert "deployment_mode" in mode_data
    assert "role" in mode_data
    print(f"    [+] GET /api/system/mode: Mode={mode_data['deployment_mode']}, Role={mode_data['role']}")

    # 2. Collector Status (Honest Privilege Reporting)
    res_status = client.get("/api/system/collector-status")
    assert res_status.status_code == 200
    status_data = res_status.json()
    assert "is_admin" in status_data
    assert "security_channel" in status_data
    print(f"    [+] GET /api/system/collector-status: Admin={status_data['is_admin']}, SecChannel={status_data['security_channel']['status']}")

    # 3. SCA Compliance
    res_sca = client.get("/api/sca/compliance")
    assert res_sca.status_code == 200
    sca_data = res_sca.json()
    assert "score" in sca_data and "total" in sca_data
    print(f"    [+] GET /api/sca/compliance: Score={sca_data['score']}%, Checks={sca_data['total']}")

    # 4. Software Inventory & CVEs
    res_inv = client.get("/api/inventory/software")
    assert res_inv.status_code == 200
    res_cve = client.get("/api/sca/vulnerabilities")
    assert res_cve.status_code == 200
    print(f"    [+] GET /api/inventory/software & /api/sca/vulnerabilities responsive.")

    # 5. Rootkit & Driver Audit
    res_rk = client.get("/api/sca/rootkit")
    assert res_rk.status_code == 200
    rk_data = res_rk.json()
    assert "hidden_processes" in rk_data and "audited_drivers" in rk_data
    print(f"    [+] GET /api/sca/rootkit: Audited {len(rk_data['audited_drivers'])} kernel drivers.")

    # 6. Audit Trail
    res_audit = client.get("/api/audit")
    assert res_audit.status_code == 200
    print(f"    [+] GET /api/audit: Retrieved {len(res_audit.json())} audit trail records.")

def test_phase10_preflight_readiness():
    print("[*] Test 4: Verifying pre-flight standalone startup readiness...")
    report = run_preflight_checks(DeploymentMode.STANDALONE)
    assert report["can_start"] is True, f"Preflight checks failed for standalone mode: {report.get('checks', [])}"
    print(f"    [+] Standalone preflight passed: {len(report['checks'])} checks evaluated, can_start=True.")

if __name__ == "__main__":
    print("\n========================================================")
    print("PHASE 10 AUTOMATED VERIFICATION: FRONTEND & DEPLOYMENT")
    print("========================================================\n")
    try:
        test_phase10_frontend_assets()
        test_phase10_static_serving()
        test_phase10_frontend_api_endpoints()
        test_phase10_preflight_readiness()
        print("\n[SUCCESS] PHASE 10 VERIFICATION PASSED WITH EXIT CODE 0!\n")
        sys.exit(0)
    except AssertionError as e:
        print(f"\n[FAIL] Phase 10 Verification failed: {e}\n")
        sys.exit(1)
    except Exception as e:
        import traceback
        traceback.print_exc()
        print(f"\n[ERROR] Unexpected error during verification: {e}\n")
        sys.exit(1)
