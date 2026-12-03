"""
Unified Endpoint Agent Daemon.
Connects to Sentinel EDR Server (Port 50051) and HIDS Ingestion Server (Port 50052).
Harvests genuine OS telemetry, Windows Event Logs, FIM events, process/socket/registry/USB audits,
and maintains an active bidirectional ControlChannel for remote SOC commands.
Includes persistent offline spooling (SQLite WAL) to buffer and replay events during network disconnects.
"""
import sys
import time
import socket
import asyncio
import platform
import psutil
from pathlib import Path
from typing import List, Dict, Any

# Add project root to path
ROOT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT_DIR))

import grpc
from agent.config import (
    ENDPOINT_ID, BACKEND_HOST, GRPC_EDR_PORT, GRPC_HIDS_PORT,
    HEARTBEAT_INTERVAL_SECONDS, TELEMETRY_INTERVAL_SECONDS,
    CA_CERT_PATH, AGENT_CERT_PATH, AGENT_KEY_PATH, USE_MTLS
)
from agent.grpc_gen import sentinel_pb2, sentinel_pb2_grpc
from agent.grpc_gen import hids_pb2, hids_pb2_grpc
from agent.collectors.win_events import WindowsEventCollector
from agent.collectors.telemetry import TelemetryCollector
from agent.collectors.fim import FIMCollector
from agent.collectors.monitors import HIDSMonitors
from agent.collectors.software_inventory import SoftwareInventoryCollector
from agent.control.executor import CommandExecutor
from agent.spool import agent_spool

class UnifiedAgent:
    def __init__(self):
        self.endpoint_id = ENDPOINT_ID
        self.hostname = socket.gethostname()
        self.edr_channel = None
        self.hids_channel = None
        self.edr_stub = None
        self.hids_stub = None
        
        # Collectors, Spool & Executor
        self.telemetry = TelemetryCollector()
        self.win_events = WindowsEventCollector()
        self.fim = FIMCollector()
        self.monitors = HIDSMonitors()
        self.software = SoftwareInventoryCollector()
        self.executor = CommandExecutor(self.fim)
        self.spool = agent_spool
        
        self.running = True
        self.is_connected = False
        self.control_response_queue = asyncio.Queue()

    async def connect(self):
        edr_target = f"{BACKEND_HOST}:{GRPC_EDR_PORT}"
        hids_target = f"{BACKEND_HOST}:{GRPC_HIDS_PORT}"
        
        has_certs = (
            CA_CERT_PATH.exists() and
            AGENT_CERT_PATH.exists() and
            AGENT_KEY_PATH.exists()
        )

        channel_options = [
            ("grpc.max_receive_message_length", 32 * 1024 * 1024),
            ("grpc.max_send_message_length", 32 * 1024 * 1024),
        ]

        if USE_MTLS and has_certs:
            print(f"[*] Mutual TLS (mTLS) ENABLED: Authenticating with client cert {AGENT_CERT_PATH.name}...")
            ca_bytes = CA_CERT_PATH.read_bytes()
            cert_bytes = AGENT_CERT_PATH.read_bytes()
            key_bytes = AGENT_KEY_PATH.read_bytes()
            creds = grpc.ssl_channel_credentials(
                root_certificates=ca_bytes,
                private_key=key_bytes,
                certificate_chain=cert_bytes,
            )
            secure_options = list(channel_options)
            if BACKEND_HOST in ("127.0.0.1", "localhost"):
                secure_options.append(("grpc.ssl_target_name_override", "localhost"))

            print(f"[*] Connecting to EDR Server on {edr_target} (mTLS Secured)...")
            self.edr_channel = grpc.aio.secure_channel(edr_target, creds, options=secure_options)
            self.edr_stub = sentinel_pb2_grpc.SentinelEDRServiceStub(self.edr_channel)

            print(f"[*] Connecting to HIDS Server on {hids_target} (mTLS Secured)...")
            self.hids_channel = grpc.aio.secure_channel(hids_target, creds, options=secure_options)
            self.hids_stub = hids_pb2_grpc.HIDSIngestionServiceStub(self.hids_channel)
        else:
            print(f"[*] Connecting to EDR Server on {edr_target} (Plaintext)...")
            self.edr_channel = grpc.aio.insecure_channel(edr_target, options=channel_options)
            self.edr_stub = sentinel_pb2_grpc.SentinelEDRServiceStub(self.edr_channel)

            print(f"[*] Connecting to HIDS Server on {hids_target} (Plaintext)...")
            self.hids_channel = grpc.aio.insecure_channel(hids_target, options=channel_options)
            self.hids_stub = hids_pb2_grpc.HIDSIngestionServiceStub(self.hids_channel)

    async def register(self):
        """Initial agent registration."""
        vmem = psutil.virtual_memory()
        disk = psutil.disk_usage("C:\\") if platform.system() == "Windows" else psutil.disk_usage("/")
        
        # Get IP and MAC
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.connect(("8.8.8.8", 80))
            ip = s.getsockname()[0]
        except Exception:
            ip = "127.0.0.1"
        finally:
            s.close()

        req = sentinel_pb2.AgentRegistrationRequest(
            endpoint_id=self.endpoint_id,
            hostname=self.hostname,
            ip_address=ip,
            mac_address="00:1A:2B:3C:4D:5E",
            os_name=platform.system(),
            os_version=f"{platform.release()} (Build {platform.version()})",
            os_architecture=platform.machine(),
            agent_version="1.0.0",
            total_ram_bytes=vmem.total,
            total_disk_bytes=disk.total,
            cpu_cores=psutil.cpu_count(logical=True) or 4,
        )

        try:
            res = await self.edr_stub.RegisterAgent(req)
            print(f"[+] Registration successful: {res.message} (Server time: {res.server_time})")
            self.is_connected = True
            return True
        except Exception as e:
            print(f"[!] Registration failed: {e}")
            self.is_connected = False
            return False

    async def heartbeat_loop(self):
        """Sends periodic keepalive heartbeats."""
        while self.running:
            try:
                tel = self.telemetry.collect()
                req = sentinel_pb2.HeartbeatRequest(
                    endpoint_id=self.endpoint_id,
                    timestamp=tel["timestamp"],
                    status="ONLINE",
                    firewall_enabled=tel["firewall_enabled"],
                    defender_enabled=tel["defender_enabled"],
                    active_user=tel["logged_in_user"],
                    uptime_seconds=tel["uptime_seconds"],
                )
                await self.edr_stub.SendHeartbeat(req)
                self.is_connected = True
            except Exception:
                self.is_connected = False
            await asyncio.sleep(HEARTBEAT_INTERVAL_SECONDS)

    async def telemetry_loop(self):
        """Streams hardware and behavioral telemetry, spooling to disk if disconnected."""
        while self.running:
            try:
                data = self.telemetry.collect()
                msg = self._build_telemetry_msg(data)

                async def single_gen():
                    yield msg

                await self.edr_stub.StreamTelemetry(single_gen())
                self.is_connected = True
            except Exception:
                self.is_connected = False
                # Offline buffer
                self.spool.enqueue("telemetry", data)
            await asyncio.sleep(TELEMETRY_INTERVAL_SECONDS)

    def _build_telemetry_msg(self, data: Dict[str, Any]) -> sentinel_pb2.TelemetryData:
        return sentinel_pb2.TelemetryData(
            endpoint_id=data["endpoint_id"],
            timestamp=data["timestamp"],
            cpu_percent=data["cpu_percent"],
            ram_percent=data["ram_percent"],
            ram_used_bytes=data["ram_used_bytes"],
            ram_total_bytes=data["ram_total_bytes"],
            disk_percent=data["disk_percent"],
            disk_used_bytes=data["disk_used_bytes"],
            disk_total_bytes=data["disk_total_bytes"],
            process_count=data["process_count"],
            network_socket_count=data["network_socket_count"],
            io_read_bytes_per_sec=data["io_read_bytes_per_sec"],
            io_write_bytes_per_sec=data["io_write_bytes_per_sec"],
            uptime_seconds=data["uptime_seconds"],
            logged_in_user=data["logged_in_user"],
            firewall_enabled=data["firewall_enabled"],
            defender_enabled=data["defender_enabled"],
            mouse_cadence_events_per_sec=data["mouse_cadence_events_per_sec"],
            keyboard_cadence_events_per_sec=data["keyboard_cadence_events_per_sec"],
            cadence_ratio=data["cadence_ratio"],
        )

    async def winevents_loop(self):
        """Polls and streams Windows Event Logs, spooling to disk if disconnected."""
        while self.running:
            raw_events = []
            try:
                raw_events = self.win_events.collect_events()
                if raw_events:
                    by_channel = {}
                    for ev in raw_events:
                        ch = ev["channel"]
                        by_channel.setdefault(ch, []).append(ev)

                    for ch, ev_list in by_channel.items():
                        batch = sentinel_pb2.WindowsEventBatch(
                            endpoint_id=self.endpoint_id,
                            channel=ch,
                            batch_timestamp=int(time.time() * 1000),
                        )
                        for e in ev_list:
                            rec = self._build_winevent_record(e)
                            batch.events.append(rec)

                        async def batch_gen():
                            yield batch

                        await self.edr_stub.StreamWindowsEvents(batch_gen())
                    self.is_connected = True
            except Exception:
                self.is_connected = False
                for ev in raw_events:
                    self.spool.enqueue("windows_event", ev)
            await asyncio.sleep(5)

    def _build_winevent_record(self, e: Dict[str, Any]) -> sentinel_pb2.WindowsEventRecord:
        lvl_str = e.get("level", "Information")
        lvl_enum = sentinel_pb2.LEVEL_INFORMATION
        if "Error" in lvl_str:
            lvl_enum = sentinel_pb2.LEVEL_ERROR
        elif "Warning" in lvl_str:
            lvl_enum = sentinel_pb2.LEVEL_WARNING
        elif "AuditFailure" in lvl_str:
            lvl_enum = sentinel_pb2.LEVEL_CRITICAL

        return sentinel_pb2.WindowsEventRecord(
            record_id=e["record_id"],
            event_id=e["event_id"],
            channel=e["channel"],
            provider_name=e["provider_name"],
            computer_name=e["computer_name"],
            time_generated=e["time_generated"],
            level=lvl_enum,
            task_category=e["task_category"],
            message=e["message"],
            event_data=e.get("event_data", {}),
        )

    async def hids_monitors_loop(self):
        """Scans and streams FIM, process, socket, registry, and USB changes."""
        while self.running:
            # 1. FIM
            fim_events = []
            try:
                fim_events = self.fim.scan_for_changes()
                if fim_events:
                    async def fim_gen():
                        for fe in fim_events:
                            yield self._build_fim_event(fe)
                    await self.hids_stub.StreamFIMEvents(fim_gen())
            except Exception:
                for fe in fim_events:
                    self.spool.enqueue("fim_event", fe)

            # 2. Process events
            proc_events = []
            try:
                proc_events = self.monitors.scan_processes()
                if proc_events:
                    async def proc_gen():
                        for pe in proc_events:
                            yield self._build_process_event(pe)
                    await self.hids_stub.StreamProcessEvents(proc_gen())
            except Exception:
                for pe in proc_events:
                    self.spool.enqueue("process_event", pe)

            # 3. Network sockets
            net_events = []
            try:
                net_events = self.monitors.scan_network_sockets()
                if net_events:
                    async def net_gen():
                        for ne in net_events:
                            yield self._build_network_event(ne)
                    await self.hids_stub.StreamNetworkEvents(net_gen())
            except Exception:
                for ne in net_events:
                    self.spool.enqueue("network_event", ne)

            # 4. Registry Persistence
            reg_events = []
            try:
                reg_events = self.monitors.scan_registry()
                if reg_events:
                    async def reg_gen():
                        for re in reg_events:
                            yield self._build_registry_event(re)
                    await self.hids_stub.StreamRegistryEvents(reg_gen())
            except Exception:
                for re in reg_events:
                    self.spool.enqueue("registry_event", re)

            # 5. USB Devices
            usb_events = []
            try:
                usb_events = self.monitors.scan_usb_devices()
                if usb_events:
                    async def usb_gen():
                        for ue in usb_events:
                            yield self._build_usb_event(ue)
                    await self.hids_stub.StreamUSBEvents(usb_gen())
            except Exception:
                for ue in usb_events:
                    self.spool.enqueue("usb_event", ue)

            await asyncio.sleep(10)

    def _build_fim_event(self, fe: Dict[str, Any]) -> hids_pb2.FIMEvent:
        ctype = hids_pb2.FIM_FILE_MODIFIED
        if fe.get("change_type") == "CREATED":
            ctype = hids_pb2.FIM_FILE_CREATED
        elif fe.get("change_type") == "DELETED":
            ctype = hids_pb2.FIM_FILE_DELETED
        return hids_pb2.FIMEvent(
            endpoint_id=self.endpoint_id,
            timestamp=fe["timestamp"],
            file_path=fe["file_path"],
            change_type=ctype,
            sha256_hash=fe.get("sha256_hash") or "",
            previous_sha256_hash=fe.get("previous_sha256_hash") or "",
            baseline_sha256_hash=fe.get("baseline_sha256_hash") or "",
            unified_diff=fe.get("unified_diff") or "",
            file_size_bytes=fe.get("file_size_bytes", 0),
            is_quarantined=fe.get("is_quarantined", False),
            quarantine_path=fe.get("quarantine_path") or "",
            is_restored_from_baseline=fe.get("is_restored", False),
        )

    def _build_process_event(self, pe: Dict[str, Any]) -> hids_pb2.ProcessEvent:
        etype = hids_pb2.PROC_STARTED if pe.get("event_type") == "STARTED" else hids_pb2.PROC_TERMINATED
        return hids_pb2.ProcessEvent(
            endpoint_id=self.endpoint_id,
            timestamp=pe["timestamp"],
            event_type=etype,
            pid=pe["pid"],
            ppid=pe.get("ppid") or 0,
            process_name=pe["process_name"],
            executable_path=pe.get("executable_path") or "",
            command_line=pe.get("command_line") or "",
            username=pe.get("username") or "",
            sha256_hash=pe.get("sha256_hash") or "",
            parent_process_name=pe.get("parent_process_name") or "",
        )

    def _build_network_event(self, ne: Dict[str, Any]) -> hids_pb2.NetworkEvent:
        return hids_pb2.NetworkEvent(
            endpoint_id=self.endpoint_id,
            timestamp=ne["timestamp"],
            protocol=ne["protocol"],
            local_address=ne["local_address"],
            local_port=ne["local_port"],
            remote_address=ne["remote_address"],
            remote_port=ne["remote_port"],
            pid=ne["pid"],
            process_name=ne.get("process_name") or "",
            connection_state=ne.get("connection_state") or "",
        )

    def _build_registry_event(self, re: Dict[str, Any]) -> hids_pb2.RegistryEvent:
        return hids_pb2.RegistryEvent(
            endpoint_id=self.endpoint_id,
            timestamp=re["timestamp"],
            hive=re["hive"],
            key_path=re["key_path"],
            value_name=re.get("value_name") or "",
            value_data=re.get("value_data") or "",
            change_type=hids_pb2.REG_VALUE_SET,
        )

    def _build_usb_event(self, ue: Dict[str, Any]) -> hids_pb2.USBEvent:
        return hids_pb2.USBEvent(
            endpoint_id=self.endpoint_id,
            timestamp=ue["timestamp"],
            action=hids_pb2.USB_INSERTED,
            device_id=ue["device_id"],
            description=ue.get("description") or "",
            serial_number=ue.get("serial_number") or "",
            vendor_id=ue.get("vendor_id") or "",
            product_id=ue.get("product_id") or "",
        )

    async def spool_drain_loop(self):
        """Periodically checks the offline disk spool and drains buffered events when connected."""
        while self.running:
            try:
                pending = self.spool.pending_count()
                if pending > 0 and self.is_connected:
                    batch = self.spool.peek_batch(50)
                    delivered_ids = []
                    for rid, etype, payload in batch:
                        try:
                            if etype == "telemetry":
                                msg = self._build_telemetry_msg(payload)
                                async def single_gen():
                                    yield msg
                                await self.edr_stub.StreamTelemetry(single_gen())
                            elif etype == "windows_event":
                                batch_msg = sentinel_pb2.WindowsEventBatch(
                                    endpoint_id=self.endpoint_id,
                                    channel=payload.get("channel", "Security"),
                                    batch_timestamp=int(time.time() * 1000),
                                )
                                batch_msg.events.append(self._build_winevent_record(payload))
                                async def wgen():
                                    yield batch_msg
                                await self.edr_stub.StreamWindowsEvents(wgen())
                            elif etype == "fim_event":
                                fmsg = self._build_fim_event(payload)
                                async def fgen():
                                    yield fmsg
                                await self.hids_stub.StreamFIMEvents(fgen())
                            elif etype == "process_event":
                                pmsg = self._build_process_event(payload)
                                async def pgen():
                                    yield pmsg
                                await self.hids_stub.StreamProcessEvents(pgen())
                            elif etype == "network_event":
                                nmsg = self._build_network_event(payload)
                                async def ngen():
                                    yield nmsg
                                await self.hids_stub.StreamNetworkEvents(ngen())
                            elif etype == "registry_event":
                                rmsg = self._build_registry_event(payload)
                                async def rgen():
                                    yield rmsg
                                await self.hids_stub.StreamRegistryEvents(rgen())
                            elif etype == "usb_event":
                                umsg = self._build_usb_event(payload)
                                async def ugen():
                                    yield umsg
                                await self.hids_stub.StreamUSBEvents(ugen())

                            delivered_ids.append(rid)
                        except Exception:
                            # Reconnection error, abort this batch and retry later
                            break

                    if delivered_ids:
                        self.spool.mark_delivered(delivered_ids)
                        print(f"[+] Replayed {len(delivered_ids)} spooled offline events. ({self.spool.pending_count()} pending)")
            except Exception as e:
                pass
            await asyncio.sleep(5)

    async def control_channel_loop(self):
        """Maintains the bidirectional gRPC stream to receive commands from the server."""
        while self.running:
            try:
                # First response sends initial greeting/registration to open channel
                initial_resp = sentinel_pb2.ControlResponse(
                    command_id="INITIAL_HANDSHAKE",
                    endpoint_id=self.endpoint_id,
                    success=True,
                    exit_code=0,
                    output_payload_json="{}",
                    executed_at=int(time.time() * 1000),
                )
                await self.control_response_queue.put(initial_resp)

                async def request_stream():
                    while self.running:
                        resp = await self.control_response_queue.get()
                        yield resp
                        self.control_response_queue.task_done()

                # Call bidirectional stream
                call = self.edr_stub.OpenControlChannel(request_stream())
                print(f"[+] Bidirectional ControlChannel established with EDR Server.")

                async for command in call:
                    cmd_name = sentinel_pb2.CommandType.Name(command.command_type).replace("CMD_", "")
                    print(f"[*] Received SOC Command: {cmd_name} (ID: {command.command_id})")
                    params = dict(command.parameters)

                    success, code, out, err = self.executor.execute(cmd_name, params)
                    print(f"[+] Command {command.command_id} completed: Success={success}, Code={code}")

                    resp = sentinel_pb2.ControlResponse(
                        command_id=command.command_id,
                        endpoint_id=self.endpoint_id,
                        success=success,
                        exit_code=code,
                        output_payload_json=out,
                        error_message=err,
                        executed_at=int(time.time() * 1000),
                    )
                    await self.control_response_queue.put(resp)

            except Exception as e:
                self.is_connected = False
                await asyncio.sleep(5)

    async def run(self):
        await self.connect()
        registered = False
        while not registered and self.running:
            registered = await self.register()
            if not registered:
                print("[!] Retrying registration in 3s...")
                await asyncio.sleep(3)

        # Launch all asynchronous monitoring and spooling loops
        tasks = [
            asyncio.create_task(self.heartbeat_loop()),
            asyncio.create_task(self.telemetry_loop()),
            asyncio.create_task(self.winevents_loop()),
            asyncio.create_task(self.hids_monitors_loop()),
            asyncio.create_task(self.spool_drain_loop()),
            asyncio.create_task(self.control_channel_loop()),
        ]
        print(f"\n========================================================")
        print(f"[+] UNIFIED ENDPOINT AGENT ONLINE: {self.hostname} ({self.endpoint_id})")
        print(f"    Spool Queue Storage: {self.spool.db_path.name} ({self.spool.pending_count()} pending)")
        print(f"========================================================\n")
        await asyncio.gather(*tasks)

if __name__ == "__main__":
    agent = UnifiedAgent()
    try:
        asyncio.run(agent.run())
    except KeyboardInterrupt:
        print("\n[*] Agent shutting down...")
