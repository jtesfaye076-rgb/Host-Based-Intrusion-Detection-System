"""
HIDS Ingestion & Analysis gRPC Service Implementation (Port 50052).
Handles FIM streams, process start/stop streams, outbound socket connections,
Windows registry persistence changes, USB hardware insertions, and file streaming for YARA scanning.
"""
import time
from datetime import datetime, timezone

from backend.app.grpc_gen import hids_pb2, hids_pb2_grpc
from backend.app.database import SessionLocal
from backend.app.engine.queue import event_queue
from backend.app.engine.threat_intel import ThreatIntelEngine

class HIDSIngestionService(hids_pb2_grpc.HIDSIngestionServiceServicer):
    async def StreamFIMEvents(self, request_iterator, context):
        count = 0
        async for event in request_iterator:
            count += 1
            change_type_str = hids_pb2.FIMChangeType.Name(event.change_type).replace("FIM_FILE_", "").replace("FIM_", "")
            payload = {
                "endpoint_id": event.endpoint_id,
                "timestamp": event.timestamp,
                "file_path": event.file_path,
                "change_type": change_type_str,
                "sha256_hash": event.sha256_hash,
                "previous_sha256_hash": event.previous_sha256_hash,
                "baseline_sha256_hash": event.baseline_sha256_hash,
                "unified_diff": event.unified_diff,
                "file_size_bytes": event.file_size_bytes,
                "is_quarantined": event.is_quarantined,
                "quarantine_path": event.quarantine_path,
                "is_restored": event.is_restored_from_baseline,
            }
            await event_queue.put("fim_event", payload)

        return hids_pb2.HIDSAck(
            acknowledged=True,
            count=count,
            server_timestamp=int(time.time() * 1000),
            message=f"Ingested {count} FIM events",
        )

    async def StreamProcessEvents(self, request_iterator, context):
        count = 0
        async for event in request_iterator:
            count += 1
            action_str = "STARTED" if event.event_type == hids_pb2.PROC_STARTED else "TERMINATED"
            payload = {
                "endpoint_id": event.endpoint_id,
                "timestamp": event.timestamp,
                "event_type": action_str,
                "pid": event.pid,
                "ppid": event.ppid,
                "process_name": event.process_name,
                "executable_path": event.executable_path,
                "command_line": event.command_line,
                "username": event.username,
                "sha256_hash": event.sha256_hash,
                "parent_process_name": event.parent_process_name,
            }
            await event_queue.put("process_event", payload)

        return hids_pb2.HIDSAck(
            acknowledged=True,
            count=count,
            server_timestamp=int(time.time() * 1000),
            message=f"Ingested {count} process events",
        )

    async def StreamNetworkEvents(self, request_iterator, context):
        count = 0
        async for event in request_iterator:
            count += 1
            payload = {
                "endpoint_id": event.endpoint_id,
                "timestamp": event.timestamp,
                "protocol": event.protocol,
                "local_address": event.local_address,
                "local_port": event.local_port,
                "remote_address": event.remote_address,
                "remote_port": event.remote_port,
                "pid": event.pid,
                "process_name": event.process_name,
                "connection_state": event.connection_state,
            }
            await event_queue.put("network_event", payload)

        return hids_pb2.HIDSAck(
            acknowledged=True,
            count=count,
            server_timestamp=int(time.time() * 1000),
            message=f"Ingested {count} network socket events",
        )

    async def StreamRegistryEvents(self, request_iterator, context):
        count = 0
        async for event in request_iterator:
            count += 1
            change_str = hids_pb2.RegistryChangeType.Name(event.change_type).replace("REG_", "")
            payload = {
                "endpoint_id": event.endpoint_id,
                "timestamp": event.timestamp,
                "hive": event.hive,
                "key_path": event.key_path,
                "value_name": event.value_name,
                "value_data": event.value_data,
                "change_type": change_str,
            }
            await event_queue.put("registry_event", payload)

        return hids_pb2.HIDSAck(
            acknowledged=True,
            count=count,
            server_timestamp=int(time.time() * 1000),
            message=f"Ingested {count} registry persistence events",
        )

    async def StreamUSBEvents(self, request_iterator, context):
        count = 0
        async for event in request_iterator:
            count += 1
            action_str = "INSERTED" if event.action == hids_pb2.USB_INSERTED else "REMOVED"
            payload = {
                "endpoint_id": event.endpoint_id,
                "timestamp": event.timestamp,
                "action": action_str,
                "device_id": event.device_id,
                "description": event.description,
                "serial_number": event.serial_number,
                "vendor_id": event.vendor_id,
                "product_id": event.product_id,
            }
            await event_queue.put("usb_event", payload)

        return hids_pb2.HIDSAck(
            acknowledged=True,
            count=count,
            server_timestamp=int(time.time() * 1000),
            message=f"Ingested {count} USB events",
        )

    async def StreamFileForAnalysis(self, request_iterator, context):
        """
        Receives chunks of a suspicious file (<8MB total) streamed by an agent.
        Runs in-memory YARA pattern scanning and checks against MalwareBazaar hashes.
        """
        file_bytes = bytearray()
        sha256 = ""
        file_path = ""
        ep_id = ""

        async for chunk in request_iterator:
            ep_id = chunk.endpoint_id
            file_path = chunk.file_path
            sha256 = chunk.sha256_hash
            file_bytes.extend(chunk.chunk_data)

        # Scan with ThreatIntelEngine
        with SessionLocal() as db:
            # 1. Check known malicious hash
            known_match = ThreatIntelEngine.check_hash(db, sha256)
            if known_match:
                return hids_pb2.FileScanResult(
                    sha256_hash=sha256,
                    file_path=file_path,
                    is_malicious=True,
                    threat_name=known_match.malware_name,
                    yara_matches=[f"Known_MalwareBazaar_{known_match.threat_type}"],
                    severity=known_match.severity,
                    scan_timestamp=int(time.time() * 1000),
                    plain_english_details=f"Matches known malware signature in Threat Intelligence DB: {known_match.malware_name}",
                )

            # 2. In-memory YARA pattern match
            is_mal, threat_name, yara_matches, severity = ThreatIntelEngine.scan_file_bytes(
                db, bytes(file_bytes), file_path
            )

        return hids_pb2.FileScanResult(
            sha256_hash=sha256,
            file_path=file_path,
            is_malicious=is_mal,
            threat_name=threat_name,
            yara_matches=yara_matches,
            severity=severity,
            scan_timestamp=int(time.time() * 1000),
            plain_english_details=(
                f"File analyzed: {len(file_bytes)} bytes. Matches: {', '.join(yara_matches) if yara_matches else 'None'}."
            ),
        )
