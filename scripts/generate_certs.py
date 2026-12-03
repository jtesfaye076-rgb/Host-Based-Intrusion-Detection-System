"""
PKI Certificate Generator Utility.
Generates enterprise Root CA, Server Certificate (with SANs), and default Agent Certificate.
"""
import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT_DIR))

from backend.app.config import settings
from backend.app.control.pki import PKIManager

def main():
    print("\n========================================================")
    print("[*] GENERATING ENTERPRISE MUTUAL TLS CERTIFICATES...")
    print(f"    Target Directory: {settings.CERT_DIR}")
    print("========================================================\n")

    settings.CERT_DIR.mkdir(parents=True, exist_ok=True)
    ca_cert_path = settings.CA_CERT_PATH
    ca_key_path = settings.CERT_DIR / "ca.key"
    server_cert_path = settings.SERVER_CERT_PATH
    server_key_path = settings.SERVER_KEY_PATH
    agent_cert_path = settings.AGENT_CERT_PATH
    agent_key_path = settings.AGENT_KEY_PATH

    # 1. Generate Root CA
    PKIManager.generate_ca(ca_cert_path, ca_key_path)

    # 2. Generate Server Certificate
    PKIManager.generate_server_cert(
        ca_cert_path=ca_cert_path,
        ca_key_path=ca_key_path,
        cert_path=server_cert_path,
        key_path=server_key_path,
        server_hostname=settings.LOCAL_HOSTNAME,
    )

    # 3. Generate Sample Remote Agent Certificate
    sample_ep_id = "EP-REMOTE-AGENT-01"
    PKIManager.generate_agent_cert(
        ca_cert_path=ca_cert_path,
        ca_key_path=ca_key_path,
        endpoint_id=sample_ep_id,
        cert_path=agent_cert_path,
        key_path=agent_key_path,
    )

    print("\n========================================================")
    print("[+] PKI GENERATION COMPLETE: All certificates generated!")
    print(f"    - Root CA:   {ca_cert_path}")
    print(f"    - Server:    {server_cert_path}")
    print(f"    - Agent:     {agent_cert_path}")
    print("========================================================\n")

if __name__ == "__main__":
    main()
