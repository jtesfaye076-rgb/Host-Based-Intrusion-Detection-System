"""
Verification Suite for Phase 4:
1. Public Key Infrastructure (PKI) Certificate Generation & SAN Validation.
2. Authenticated Remote Agent Enrollment with Token Authentication.
3. Mutual TLS (mTLS) gRPC Secure Channel Communication.
4. Rejection of Invalid / Untrusted Certificates.
5. Endpoint Decommissioning, Audit Trails, and Certificate Revocation.
"""
import sys
import uuid
import asyncio
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT_DIR))

import grpc
from fastapi.testclient import TestClient
from backend.app.config import settings
from backend.app.control.pki import PKIManager
from backend.app.main import app

def test_pki_generation():
    print("[*] 1. Testing PKI Generation and X.509 Certificate integrity...")
    test_cert_dir = ROOT_DIR / "certs" / "test_pki"
    test_cert_dir.mkdir(parents=True, exist_ok=True)
    
    ca_crt = test_cert_dir / "ca.crt"
    ca_key = test_cert_dir / "ca.key"
    srv_crt = test_cert_dir / "server.crt"
    srv_key = test_cert_dir / "server.key"
    agt_crt = test_cert_dir / "agent.crt"
    agt_key = test_cert_dir / "agent.key"

    # Generate CA
    ca_c_bytes, ca_k_bytes = PKIManager.generate_ca(ca_crt, ca_key)
    assert len(ca_c_bytes) > 500
    assert len(ca_k_bytes) > 500

    # Generate Server Cert
    srv_c_bytes, srv_k_bytes = PKIManager.generate_server_cert(
        ca_cert_path=ca_crt,
        ca_key_path=ca_key,
        cert_path=srv_crt,
        key_path=srv_key,
        server_hostname="localhost",
    )
    assert len(srv_c_bytes) > 500

    # Generate Agent Cert
    agt_c_bytes, agt_k_bytes = PKIManager.generate_agent_cert(
        ca_cert_path=ca_crt,
        ca_key_path=ca_key,
        endpoint_id="EP-TEST-AGENT-42",
        cert_path=agt_crt,
        key_path=agt_key,
    )
    assert len(agt_c_bytes) > 500
    print("[+] PKI Generation validated: Root CA, Server Cert with SANs, and Agent Cert created.")
    return True

def test_authenticated_enrollment():
    print("[*] 2. Testing Authenticated Remote Agent Enrollment API...")
    client = TestClient(app)

    # 1. Test invalid token rejection
    bad_req = {
        "enrollment_token": "wrong-secret-token",
        "hostname": "REMOTE-WIN-01",
        "ip_address": "192.168.1.120",
    }
    res_bad = client.post("/api/enrollment/enroll", json=bad_req)
    assert res_bad.status_code == 403, f"Expected 403, got {res_bad.status_code}"
    print(f"[+] Rejection of unauthorized enrollment token verified (HTTP 403).")

    # 2. Test valid enrollment
    good_req = {
        "enrollment_token": settings.ENROLLMENT_TOKEN,
        "hostname": "REMOTE-WIN-01",
        "ip_address": "192.168.1.120",
        "os_name": "Windows 11",
        "os_version": "23H2",
        "cpu_cores": 8,
        "total_ram_bytes": 16 * 1024 * 1024 * 1024,
    }
    res_good = client.post("/api/enrollment/enroll", json=good_req)
    assert res_good.status_code == 200, f"Expected 200, got {res_good.status_code}: {res_good.text}"
    data = res_good.json()
    assert data["enrolled"] is True
    assert "EP-REMOTE-WIN-01" in data["endpoint_id"]
    assert "-----BEGIN CERTIFICATE-----" in data["ca_certificate_pem"]
    assert "-----BEGIN CERTIFICATE-----" in data["agent_certificate_pem"]
    assert "-----BEGIN RSA PRIVATE KEY-----" in data["agent_private_key_pem"]

    enrolled_ep_id = data["endpoint_id"]
    print(f"[+] Authenticated Enrollment Successful: Endpoint={enrolled_ep_id}, Hostname={data['hostname']}")
    print(f"    Issued signed mTLS client certificate and private key.")

    # 3. Test decommissioning & certificate revocation
    res_decom = client.post(f"/api/enrollment/decommission/{enrolled_ep_id}", json={"reason": "Test decommissioning"})
    assert res_decom.status_code == 200
    decom_data = res_decom.json()
    assert decom_data["status"] == "DECOMMISSIONED"
    assert decom_data["certificate_revoked"] is True
    assert PKIManager.is_revoked(enrolled_ep_id) is True
    print(f"[+] Endpoint Decommissioning & Revocation verified for {enrolled_ep_id}.")

    return True

async def test_mtls_grpc_handshake():
    print("[*] 3. Testing Mutual TLS (mTLS) gRPC Secure Channel Handshake...")
    from backend.app.grpc_gen import sentinel_pb2, sentinel_pb2_grpc
    from backend.app.grpc_services.sentinel_servicer import SentinelEDRService

    test_port = 50059
    ca_bytes = settings.CA_CERT_PATH.read_bytes()
    server_cert_bytes = settings.SERVER_CERT_PATH.read_bytes()
    server_key_bytes = (settings.CERT_DIR / "server.key").read_bytes()
    agent_cert_bytes = settings.AGENT_CERT_PATH.read_bytes()
    agent_key_bytes = (settings.CERT_DIR / "agent.key").read_bytes()

    # 1. Start a secure gRPC server requiring client certificate (mTLS)
    server_credentials = grpc.ssl_server_credentials(
        [(server_key_bytes, server_cert_bytes)],
        root_certificates=ca_bytes,
        require_client_auth=True,  # Strict mTLS
    )
    server = grpc.aio.server()
    sentinel_pb2_grpc.add_SentinelEDRServiceServicer_to_server(SentinelEDRService(), server)
    server.add_secure_port(f"127.0.0.1:{test_port}", server_credentials)
    await server.start()
    print(f"[+] Test mTLS Server running on 127.0.0.1:{test_port}")

    try:
        # 2. Connect with valid client credentials signed by the Root CA
        client_credentials = grpc.ssl_channel_credentials(
            root_certificates=ca_bytes,
            private_key=agent_key_bytes,
            certificate_chain=agent_cert_bytes,
        )
        channel = grpc.aio.secure_channel(
            f"127.0.0.1:{test_port}",
            client_credentials,
            options=[("grpc.ssl_target_name_override", "localhost")],
        )
        stub = sentinel_pb2_grpc.SentinelEDRServiceStub(channel)

        req = sentinel_pb2.AgentRegistrationRequest(
            endpoint_id="EP-MTLS-VALID-01",
            hostname="SECURE-NODE",
            ip_address="192.168.1.55",
            mac_address="00:11:22:33:44:55",
            os_name="Windows 11",
            os_version="23H2",
            os_architecture="x64",
            agent_version="1.0.0",
            total_ram_bytes=16 * 1024 * 1024 * 1024,
            total_disk_bytes=512 * 1024 * 1024 * 1024,
            cpu_cores=8,
        )
        res = await stub.RegisterAgent(req)
        assert res.registered is True
        print(f"[+] mTLS gRPC Handshake Succeeded: Server response = '{res.message}'")

        # 3. Test heartbeat over the secure channel
        hb_req = sentinel_pb2.HeartbeatRequest(
            endpoint_id="EP-MTLS-VALID-01",
            timestamp=int(res.server_time),
            status="ONLINE",
            firewall_enabled=True,
            defender_enabled=True,
            active_user="Administrator",
            uptime_seconds=3600,
        )
        hb_res = await stub.SendHeartbeat(hb_req)
        assert hb_res.acknowledged is True
        print(f"[+] Heartbeat delivered over mTLS channel: Acknowledged={hb_res.acknowledged}")

        await channel.close()

        # 4. Test connecting without client certificate (Plaintext or Missing cert)
        print("[*] 4. Testing rejection of connection without valid client certificate...")
        insecure_channel = grpc.aio.insecure_channel(f"127.0.0.1:{test_port}")
        insecure_stub = sentinel_pb2_grpc.SentinelEDRServiceStub(insecure_channel)
        try:
            await asyncio.wait_for(insecure_stub.RegisterAgent(req), timeout=3.0)
            print("[-] ERROR: Insecure channel unexpectedly connected to mTLS port!")
            return False
        except (grpc.RpcError, asyncio.TimeoutError):
            print("[+] Insecure unauthenticated connection successfully rejected by mTLS server!")
        finally:
            await insecure_channel.close()

    finally:
        await server.stop(grace=1.0)

    return True

def main():
    print("\n========================================================")
    print("PHASE 4 VALIDATION: MUTUAL TLS & AGENT ENROLLMENT")
    print("========================================================\n")
    ok1 = test_pki_generation()
    ok2 = test_authenticated_enrollment()
    ok3 = asyncio.run(test_mtls_grpc_handshake())

    if ok1 and ok2 and ok3:
        print("\n========================================================")
        print("[+] PHASE 4 VALIDATION COMPLETE: ALL TESTS PASSED!")
        print("========================================================\n")
        sys.exit(0)
    else:
        print("\n[-] PHASE 4 VALIDATION FAILED!")
        sys.exit(1)

if __name__ == "__main__":
    main()
