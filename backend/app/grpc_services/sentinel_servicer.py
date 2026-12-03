"""
Sentinel EDR gRPC Service Implementation (Port 50051).
Handles agent handshakes, heartbeats, continuous telemetry streams,
Windows Event Log batches, and the persistent bidirectional ControlChannel.
"""
import grpc
import time
import asyncio
from datetime import datetime, timezone
from google.protobuf.json_format import MessageToDict

from backend.app.grpc_gen import sentinel_pb2, sentinel_pb2_grpc
from backend.app.database import SessionLocal
from backend.app.models.endpoint import Endpoint
from backend.app.engine.queue import event_queue
from backend.app.control.manager import ControlManager
from backend.app.control.pki import PKIManager

class SentinelEDRService(sentinel_pb2_grpc.SentinelEDRServiceServicer):
    async def RegisterAgent(self, request: sentinel_pb2.AgentRegistrationRequest, context):
        """Initial registration and capability handshake for an endpoint agent."""
        ep_id = request.endpoint_id
        if PKIManager.is_revoked(ep_id):
            await context.abort(grpc.StatusCode.UNAUTHENTICATED, f"Endpoint {ep_id} has been decommissioned and its certificate revoked.")
        now = datetime.now(timezone.utc)

        with SessionLocal() as db:
            endpoint = db.query(Endpoint).filter_by(id=ep_id).first()
            if not endpoint:
                endpoint = Endpoint(
                    id=ep_id,
                    hostname=request.hostname,
                    ip_address=request.ip_address,
                    mac_address=request.mac_address,
                    os_name=request.os_name,
                    os_version=request.os_version,
                    os_architecture=request.os_architecture,
                    agent_version=request.agent_version,
                    cpu_cores=request.cpu_cores,
                    total_ram_bytes=request.total_ram_bytes,
                    total_disk_bytes=request.total_disk_bytes,
                    status="ONLINE",
                    registered_at=now,
                    last_heartbeat=now,
                )
                db.add(endpoint)
            else:
                endpoint.hostname = request.hostname
                endpoint.ip_address = request.ip_address
                endpoint.os_version = request.os_version
                endpoint.agent_version = request.agent_version
                endpoint.status = "ONLINE"
                endpoint.last_heartbeat = now
            db.commit()

        return sentinel_pb2.AgentRegistrationResponse(
            registered=True,
            message="Endpoint registered successfully with Sentinel EDR Core",
            server_time=int(now.timestamp() * 1000),
            heartbeat_interval_sec=10,
            telemetry_interval_sec=10,
            assigned_policy_id="DEFAULT_EDR_POLICY",
        )

    async def SendHeartbeat(self, request: sentinel_pb2.HeartbeatRequest, context):
        """Keepalive heartbeat every 10-15s updating posture and checking pending commands."""
        ep_id = request.endpoint_id
        now = datetime.now(timezone.utc)

        with SessionLocal() as db:
            ep = db.query(Endpoint).filter_by(id=ep_id).first()
            if ep:
                ep.last_heartbeat = now
                ep.status = "ONLINE"
                ep.firewall_enabled = request.firewall_enabled
                ep.defender_enabled = request.defender_enabled
                ep.uptime_seconds = request.uptime_seconds
                if request.active_user:
                    ep.active_user = request.active_user
                db.commit()

        has_commands = ControlManager.is_connected(ep_id)
        return sentinel_pb2.HeartbeatResponse(
            acknowledged=True,
            server_time=int(now.timestamp() * 1000),
            has_pending_commands=has_commands,
        )

    async def StreamTelemetry(self, request_iterator, context):
        """Receives a continuous stream of hardware, socket, and behavioral telemetry."""
        count = 0
        async for telemetry in request_iterator:
            count += 1
            payload = {
                "endpoint_id": telemetry.endpoint_id,
                "timestamp": telemetry.timestamp,
                "cpu_percent": telemetry.cpu_percent,
                "ram_percent": telemetry.ram_percent,
                "ram_used_bytes": telemetry.ram_used_bytes,
                "ram_total_bytes": telemetry.ram_total_bytes,
                "disk_percent": telemetry.disk_percent,
                "disk_used_bytes": telemetry.disk_used_bytes,
                "disk_total_bytes": telemetry.disk_total_bytes,
                "process_count": telemetry.process_count,
                "network_socket_count": telemetry.network_socket_count,
                "io_read_bytes_per_sec": telemetry.io_read_bytes_per_sec,
                "io_write_bytes_per_sec": telemetry.io_write_bytes_per_sec,
                "uptime_seconds": telemetry.uptime_seconds,
                "logged_in_user": telemetry.logged_in_user,
                "firewall_enabled": telemetry.firewall_enabled,
                "defender_enabled": telemetry.defender_enabled,
                "mouse_cadence_events_per_sec": telemetry.mouse_cadence_events_per_sec,
                "keyboard_cadence_events_per_sec": telemetry.keyboard_cadence_events_per_sec,
                "cadence_ratio": telemetry.cadence_ratio,
            }
            # Put into async ingestion queue non-blockingly
            await event_queue.put("telemetry", payload)

        return sentinel_pb2.StreamAck(
            acknowledged=True,
            count=count,
            server_timestamp=int(time.time() * 1000),
            message=f"Ingested {count} telemetry frames",
        )

    async def StreamWindowsEvents(self, request_iterator, context):
        """Receives batches of real Windows Event Logs from endpoint agents."""
        total_events = 0
        async for batch in request_iterator:
            ep_id = batch.endpoint_id
            channel = batch.channel
            for ev in batch.events:
                total_events += 1
                payload = {
                    "endpoint_id": ep_id,
                    "channel": channel,
                    "event_id": ev.event_id,
                    "record_id": ev.record_id,
                    "provider_name": ev.provider_name,
                    "computer_name": ev.computer_name,
                    "time_generated": ev.time_generated,
                    "level": sentinel_pb2.EventSeverityLevel.Name(ev.level).replace("LEVEL_", ""),
                    "task_category": ev.task_category,
                    "message": ev.message,
                    "event_data": dict(ev.event_data),
                    "raw_xml": ev.raw_xml_or_json,
                }
                await event_queue.put("windows_event", payload)

        return sentinel_pb2.StreamAck(
            acknowledged=True,
            count=total_events,
            server_timestamp=int(time.time() * 1000),
            message=f"Ingested {total_events} Windows event records",
        )

    async def OpenControlChannel(self, request_iterator, context):
        """
        Bidirectional control channel stream.
        Yields ControlCommands to the agent, and reads ControlResponses returned by the agent.
        """
        # Determine peer and endpoint
        endpoint_id = None
        cmd_queue = None

        async def response_reader():
            nonlocal endpoint_id, cmd_queue
            try:
                async for response in request_iterator:
                    if not endpoint_id:
                        endpoint_id = response.endpoint_id
                        cmd_queue = ControlManager.register_endpoint_channel(endpoint_id)
                    ControlManager.handle_command_response(response)
            except Exception as e:
                pass
            finally:
                if endpoint_id:
                    ControlManager.unregister_endpoint_channel(endpoint_id)

        reader_task = asyncio.create_task(response_reader())

        # Wait until registration or queue is established
        # In gRPC bi-di stream, we first yield when items are available in cmd_queue
        try:
            while not reader_task.done():
                if cmd_queue:
                    try:
                        cmd = await asyncio.wait_for(cmd_queue.get(), timeout=1.0)
                        yield cmd
                        cmd_queue.task_done()
                    except asyncio.TimeoutError:
                        continue
                else:
                    await asyncio.sleep(0.5)
        except asyncio.CancelledError:
            pass
        finally:
            reader_task.cancel()
            if endpoint_id:
                ControlManager.unregister_endpoint_channel(endpoint_id)
