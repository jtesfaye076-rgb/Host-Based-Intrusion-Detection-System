"""
Activity & Threat Simulation Script.
Demonstrates live rule detection, FIM diffs, and mathematical Z-score calculations
by dispatching test scenarios to the running backend.
"""
import sys
import time
import requests
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT_DIR))

API_BASE = "http://127.0.0.1:8000"

def run_simulation():
    print("[*] Running Threat & Engine Simulation...")

    # 1. Modify FIM file to generate genuine diff and FIM event
    fim_dir = ROOT_DIR / "agent" / "data" / "monitored_critical_files"
    fim_dir.mkdir(parents=True, exist_ok=True)
    sample_config = fim_dir / "critical_service_config.ini"
    
    print("[*] Simulating Unauthorized FIM File Modification...")
    sample_config.write_text(
        "[Security]\nAuthMode=CompromisedBackdoor\nAdminPort=9999\nAllowRemoteAccess=True\nMaxFailedAttempts=999\n",
        encoding="utf-8"
    )
    print(f"[+] Modified {sample_config} to trigger FIM diff and hash mismatch alert.")

    # 2. Check Backend Health
    try:
        res = requests.get(f"{API_BASE}/api/overview/kpis", timeout=5)
        if res.status_code == 200:
            print(f"[+] Backend API is live. Current KPIs: {res.json()}")
        else:
            print(f"[!] Backend returned status {res.status_code}")
    except Exception as e:
        print(f"[!] Could not connect to Backend: {e}")

if __name__ == "__main__":
    run_simulation()
