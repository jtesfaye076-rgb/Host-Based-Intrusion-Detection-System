"""
Bidirectional Control Channel Manager.
Maintains active gRPC control channel streams to online endpoint agents.
Dispatches remote commands (kill_process, stop_service, lock_endpoint, etc.)
and correlates agent execution responses.
"""
import asyncio
import uuid
import json
from datetime import datetime, timezone
from typing import Dict, Any, Optional
from sqlalchemy.orm import Session

from backend.app.database import SessionLocal
from backend.app.models.response import RemoteCommand
from backend.app.grpc_gen import sentinel_pb2

class ControlManager:
    # Map of endpoint_id -> asyncio.Queue[sentinel_pb2.ControlCommand]
    _command_queues: Dict[str, asyncio.Queue] = {}
    
    # Map of command_id -> asyncio.Future for waiting responses
    _pending_responses: Dict[str, asyncio.Future] = {}

    @classmethod
    def register_endpoint_channel(cls, endpoint_id: str) -> asyncio.Queue:
        """Called when an agent opens a bidirectional ControlChannel stream."""
        q = asyncio.Queue()
        cls._command_queues[endpoint_id] = q
        return q

    @classmethod
    def unregister_endpoint_channel(cls, endpoint_id: str):
        """Called when an agent disconnects its ControlChannel."""
        if endpoint_id in cls._command_queues:
            del cls._command_queues[endpoint_id]

    @classmethod
    def is_connected(cls, endpoint_id: str) -> bool:
        return endpoint_id in cls._command_queues

    @classmethod
    async def dispatch_command(
        cls,
        endpoint_id: str,
        command_type: str,
        parameters: Dict[str, str],
        issued_by: str = "SOC_ANALYST",
        timeout_seconds: int = 15,
    ) -> RemoteCommand:
        """
        Dispatches a command to the specified endpoint over the gRPC bidirectional stream.
        Records the command in the database.
        """
        cmd_id = str(uuid.uuid4())
        now = datetime.now(timezone.utc)

        cmd_enum_map = {
            "LIST_PROCESSES": sentinel_pb2.CMD_LIST_PROCESSES,
            "LIST_SERVICES": sentinel_pb2.CMD_LIST_SERVICES,
            "KILL_PROCESS": sentinel_pb2.CMD_KILL_PROCESS,
            "STOP_SERVICE": sentinel_pb2.CMD_STOP_SERVICE,
            "LOCK_ENDPOINT": sentinel_pb2.CMD_LOCK_ENDPOINT,
            "LOCK_WORKSTATION": sentinel_pb2.CMD_LOCK_ENDPOINT,
            "QUARANTINE_FILE": sentinel_pb2.CMD_QUARANTINE_FILE,
            "RESTORE_FILE": sentinel_pb2.CMD_RESTORE_FILE,
            "DELETE_FILE": sentinel_pb2.CMD_DELETE_FILE,
            "RESTART_AGENT": sentinel_pb2.CMD_RESTART_AGENT,
            "POPUP_MESSAGE": sentinel_pb2.CMD_POPUP_MESSAGE,
            "AUDIBLE_BEEP": sentinel_pb2.CMD_AUDIBLE_BEEP,
        }
        enum_val = cmd_enum_map.get(command_type.upper(), sentinel_pb2.CMD_UNSPECIFIED)

        # 1. Save to DB
        with SessionLocal() as db:
            db_cmd = RemoteCommand(
                id=cmd_id,
                endpoint_id=endpoint_id,
                command_type=command_type.upper(),
                parameters=parameters,
                status="QUEUED",
                issued_by=issued_by,
                issued_at=now,
            )
            db.add(db_cmd)
            db.commit()

        # 2. Check if targeting the local machine (Standalone or Server self-monitoring)
        from backend.app.config import settings
        if endpoint_id == settings.LOCAL_ENDPOINT_ID:
            from backend.app.engine.local_collector import local_collector
            res = local_collector.execute_local_action(command_type, parameters)
            with SessionLocal() as db:
                db_cmd = db.query(RemoteCommand).filter_by(id=cmd_id).first()
                if db_cmd:
                    db_cmd.status = "EXECUTED" if res.get("success") else "FAILED"
                    db_cmd.exit_code = res.get("exit_code", 0)
                    db_cmd.output_payload = res.get("output", "")
                    db_cmd.error_message = res.get("error", "")
                    db_cmd.executed_at = datetime.now(timezone.utc)
                    db.commit()
            return db_cmd

        # 3. Check if agent is currently connected to the control stream
        if endpoint_id not in cls._command_queues:
            with SessionLocal() as db:
                db_cmd = db.query(RemoteCommand).filter_by(id=cmd_id).first()
                if db_cmd:
                    db_cmd.status = "FAILED"
                    db_cmd.error_message = "Endpoint is not currently connected to the gRPC ControlChannel"
                    db.commit()
            return db_cmd

        # 3. Create Protobuf command message
        proto_cmd = sentinel_pb2.ControlCommand(
            command_id=cmd_id,
            endpoint_id=endpoint_id,
            command_type=enum_val,
            parameters={str(k): str(v) for k, v in parameters.items()},
            issued_at=int(now.timestamp() * 1000),
            timeout_seconds=timeout_seconds,
        )

        # 4. Prepare future to await response
        loop = asyncio.get_event_loop()
        fut = loop.create_future()
        cls._pending_responses[cmd_id] = fut

        # 5. Enqueue into endpoint's gRPC stream
        await cls._command_queues[endpoint_id].put(proto_cmd)
        
        with SessionLocal() as db:
            db_cmd = db.query(RemoteCommand).filter_by(id=cmd_id).first()
            if db_cmd:
                db_cmd.status = "SENT"
                db_cmd.sent_at = datetime.now(timezone.utc)
                db.commit()

        # 6. Wait for response with timeout
        try:
            res_data = await asyncio.wait_for(fut, timeout=timeout_seconds)
            with SessionLocal() as db:
                db_cmd = db.query(RemoteCommand).filter_by(id=cmd_id).first()
                if db_cmd:
                    db_cmd.status = "EXECUTED" if res_data.get("success") else "FAILED"
                    db_cmd.exit_code = res_data.get("exit_code")
                    db_cmd.output_payload = res_data.get("output")
                    db_cmd.error_message = res_data.get("error")
                    db_cmd.executed_at = datetime.now(timezone.utc)
                    db.commit()
            return db_cmd
        except asyncio.TimeoutError:
            with SessionLocal() as db:
                db_cmd = db.query(RemoteCommand).filter_by(id=cmd_id).first()
                if db_cmd:
                    db_cmd.status = "TIMED_OUT"
                    db_cmd.error_message = f"Command timed out after {timeout_seconds} seconds"
                    db.commit()
            return db_cmd
        finally:
            cls._pending_responses.pop(cmd_id, None)

    @classmethod
    def handle_command_response(cls, response: sentinel_pb2.ControlResponse):
        """Called when an agent yields a response back over the ControlChannel stream."""
        cmd_id = response.command_id
        if cmd_id in cls._pending_responses:
            fut = cls._pending_responses[cmd_id]
            if not fut.done():
                fut.set_result({
                    "success": response.success,
                    "exit_code": response.exit_code,
                    "output": response.output_payload_json,
                    "error": response.error_message,
                })
