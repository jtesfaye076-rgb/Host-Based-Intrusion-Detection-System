"""
Dual gRPC Server Runner.
Manages Sentinel EDR Server (Port 50051) and HIDS Ingestion Server (Port 50052)
as asynchronous background services within the backend process.
"""
import grpc
import asyncio
from concurrent import futures

from backend.app.config import settings
from backend.app.grpc_gen import sentinel_pb2_grpc, hids_pb2_grpc
from backend.app.grpc_services.sentinel_servicer import SentinelEDRService
from backend.app.grpc_services.hids_servicer import HIDSIngestionService

class DualGRPCServer:
    def __init__(self):
        self.edr_server = None
        self.hids_server = None

    async def start(self):
        # Configure Mutual TLS credentials if enabled and certificates exist
        server_creds = None
        if settings.GRPC_MTLS_ENABLED:
            if settings.CA_CERT_PATH.exists() and settings.SERVER_CERT_PATH.exists() and settings.SERVER_KEY_PATH.exists():
                ca_cert = settings.CA_CERT_PATH.read_bytes()
                server_cert = settings.SERVER_CERT_PATH.read_bytes()
                server_key = settings.SERVER_KEY_PATH.read_bytes()
                server_creds = grpc.ssl_server_credentials(
                    [(server_key, server_cert)],
                    root_certificates=ca_cert,
                    require_client_auth=True,  # Mandatory Mutual TLS (mTLS)
                )
                print(f"[+] Mutual TLS (mTLS) ENABLED: Client certificate verification enforced via CA: {settings.CA_CERT_PATH.name}")
            else:
                print(f"[!] Warning: GRPC_MTLS_ENABLED=True but certificate files not found. Falling back to insecure ports.")

        # 1. EDR Server (Port 50051)
        self.edr_server = grpc.aio.server(
            options=[
                ("grpc.max_receive_message_length", 32 * 1024 * 1024),
                ("grpc.max_send_message_length", 32 * 1024 * 1024),
            ]
        )
        sentinel_pb2_grpc.add_SentinelEDRServiceServicer_to_server(SentinelEDRService(), self.edr_server)
        edr_addr = f"{settings.GRPC_HOST}:{settings.GRPC_EDR_PORT}"
        if server_creds:
            self.edr_server.add_secure_port(edr_addr, server_creds)
        else:
            self.edr_server.add_insecure_port(edr_addr)
        await self.edr_server.start()
        print(f"[+] Sentinel EDR gRPC Server listening on {edr_addr} (mTLS={'ON' if server_creds else 'OFF'})")

        # 2. HIDS Server (Port 50052)
        self.hids_server = grpc.aio.server(
            options=[
                ("grpc.max_receive_message_length", 32 * 1024 * 1024),
                ("grpc.max_send_message_length", 32 * 1024 * 1024),
            ]
        )
        hids_pb2_grpc.add_HIDSIngestionServiceServicer_to_server(HIDSIngestionService(), self.hids_server)
        hids_addr = f"{settings.GRPC_HOST}:{settings.GRPC_HIDS_PORT}"
        if server_creds:
            self.hids_server.add_secure_port(hids_addr, server_creds)
        else:
            self.hids_server.add_insecure_port(hids_addr)
        await self.hids_server.start()
        print(f"[+] HIDS Ingestion gRPC Server listening on {hids_addr} (mTLS={'ON' if server_creds else 'OFF'})")

    async def stop(self):
        print("[*] Shutting down dual gRPC servers...")
        if self.edr_server:
            await self.edr_server.stop(grace=2.0)
        if self.hids_server:
            await self.hids_server.stop(grace=2.0)

dual_grpc = DualGRPCServer()
