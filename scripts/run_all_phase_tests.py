"""
Master Automated Regression Suite:
Executes Phase 2 through Phase 10 verification test scripts in sequence
and verifies that all tests exit with code 0.
"""
import sys
import subprocess
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent

TEST_SCRIPTS = [
    ("Phase 2: Deployment Modes & Common Event Model", "scripts/test_phase2_modes_and_events.py"),
    ("Phase 3: Standalone Collector & In-Process Pipeline", "scripts/test_phase3_standalone_collector.py"),
    ("Phase 4: mTLS & Authenticated Remote Enrollment", "scripts/test_phase4_mtls_and_enrollment.py"),
    ("Phase 5: High-Fidelity Collection & Agent Spooling", "scripts/test_phase5_collection_and_spool.py"),
    ("Phase 6: Shared Detection Engine & Real Rules", "scripts/test_phase6_detection_engine.py"),
    ("Phase 7: Threat Intel & Air-Gapped Signature Bundles", "scripts/test_phase7_threat_intel_and_bundles.py"),
    ("Phase 8: Rootkit Auditor, CIS SCA & CVE Correlation", "scripts/test_phase8_rootkit_sca_and_cve.py"),
    ("Phase 9: Controlled Active Response, RBAC & Audit", "scripts/test_phase9_active_response_and_rbac.py"),
    ("Phase 10: Frontend SOC Dashboard & Production Readiness", "scripts/test_phase10_frontend_and_production.py"),
]

def main():
    print("\n" + "=" * 70)
    print("HIDS ENTERPRISE: COMPLETE MASTER REGRESSION TEST SUITE")
    print("=" * 70 + "\n")

    passed_count = 0
    failed = []

    for name, script_rel in TEST_SCRIPTS:
        script_path = ROOT_DIR / script_rel
        print(f"[*] RUNNING: {name} ({script_rel})...")
        proc = subprocess.run([sys.executable, str(script_path)], cwd=str(ROOT_DIR))
        if proc.returncode == 0:
            print(f"    --> [PASS] {name} passed (Exit code 0)\n")
            passed_count += 1
        else:
            print(f"    --> [FAIL] {name} failed with exit code {proc.returncode}\n")
            failed.append((name, script_rel, proc.returncode))

    print("=" * 70)
    print(f"MASTER REGRESSION SUMMARY: {passed_count}/{len(TEST_SCRIPTS)} PHASES PASSED")
    print("=" * 70)

    if failed:
        print("\nFailed Phases:")
        for name, script, code in failed:
            print(f"  - {name} ({script}): Exit code {code}")
        sys.exit(1)
    else:
        print("\nALL 9 VERIFICATION PHASES PASSED WITH EXIT CODE 0! ZERO REGRESSIONS DETECTED.\n")
        sys.exit(0)

if __name__ == "__main__":
    main()
