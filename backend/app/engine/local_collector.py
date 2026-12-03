"""
Local Endpoint Collector Service.
Enables Standalone Single-PC deployment and Central Server self-monitoring.
Directly harvests genuine OS telemetry, Windows Event Logs, FIM events, process/network/registry/USB audits,
and installed software inventory, feeding them in-process into the shared IngestionQueue and Detection Engine
without requiring external gRPC loopbacks.
"""
import asyncio
import time
from typing import Dict, Any, Optional
from datetime import datetime, timezone

from backend.app.config import settings
from backend.app.engine.queue import event_queue
from agent.collectors.telemetry import TelemetryCollector
from agent.collectors.win_events import WindowsEventCollector
from agent.config import FIM_MONITOR_DIR
from agent.collectors.fim import FIMCollector
from agent.collectors.monitors import HIDSMonitors
from agent.collectors.software_inventory import SoftwareInventoryCollector
from agent.control.executor import CommandExecutor

class LocalCollectorService:
    def __init__(self):
        self.endpoint_id = settings.LOCAL_ENDPOINT_ID
        self.hostname = settings.LOCAL_HOSTNAME
        self.running = False
        self._tasks = []
        
        # Native collectors
        self.telemetry = TelemetryCollector()
        self.win_events = WindowsEventCollector()
        self.fim = FIMCollector()
        self.monitors = HIDSMonitors()
        self.software = SoftwareInventoryCollector()
        self.executor = CommandExecutor(self.fim)
        
        # Health & Telemetry Metrics
        self.start_time = None
        self.events_collected_count = 0
        self.last_collection_time = None
        self.last_software_scan = None
        self.software_count = 0
        self.collector_status = "INITIALIZING"

    async def start(self):
        """Starts all in-process collection background tasks."""
        if self.running:
            return
        self.running = True
        self.start_time = datetime.now(timezone.utc)
        self.collector_status = "RUNNING"

        print(f"\n========================================================")
        print(f"[+] LOCAL COLLECTOR SERVICE STARTED: {self.hostname} ({self.endpoint_id})")
        print(f"    Mode: Standalone / In-Process Host Monitoring")
        print(f"========================================================\n", flush=True)

        self._tasks = [
            asyncio.create_task(self._telemetry_loop()),
            asyncio.create_task(self._winevents_loop()),
            asyncio.create_task(self._fim_loop()),
            asyncio.create_task(self._monitors_loop()),
            asyncio.create_task(self._software_loop()),
        ]

    async def stop(self):
        """Gracefully halts all local collector tasks."""
        self.running = False
        self.collector_status = "STOPPED"
        for t in self._tasks:
            t.cancel()
        print("[*] Local Collector Service stopped.", flush=True)

    def execute_local_action(self, action_type: str, parameters: Dict[str, str]) -> Dict[str, Any]:
        """
        Executes an approved response action directly on the local PC.
        Used by the Response Center in Standalone mode or for local host containment.
        """
        success, exit_code, out, err = self.executor.execute(action_type, parameters)
        return {
            "success": success,
            "exit_code": exit_code,
            "output": out,
            "error": err,
            "executed_at": datetime.now(timezone.utc).isoformat(),
        }

    def get_collector_status(self) -> Dict[str, Any]:
        """Provides real-time telemetry, privilege level, and operational health across all collectors."""
        return {
            "service_status": self.collector_status,
            "endpoint_id": self.endpoint_id,
            "hostname": self.hostname,
            "start_time": self.start_time.isoformat() if self.start_time else None,
            "events_collected_count": self.events_collected_count,
            "last_collection_time": self.last_collection_time.isoformat() if self.last_collection_time else None,
            "windows_events": self.win_events.get_channel_status(),
            "fim": {
                "active": True,
                "monitored_paths": [str(FIM_MONITOR_DIR)],
                "baseline_files_count": len(self.fim.baseline_hashes),
            },
            "monitors": {
                "active": True,
                "known_processes_count": len(self.monitors.known_pids),
                "known_sockets_count": len(self.monitors.known_sockets),
                "known_usb_devices_count": len(self.monitors.known_usb_devices),
            },
            "software_inventory": {
                "active": True,
                "total_apps": self.software_count,
                "last_scan": self.last_software_scan.isoformat() if self.last_software_scan else None,
            },
        }

    async def _telemetry_loop(self):
        """Harvests live CPU, RAM, disk, I/O rates, and security posture."""
        while self.running:
            try:
                data = await asyncio.to_thread(self.telemetry.collect)
                data["endpoint_id"] = self.endpoint_id
                await event_queue.put("telemetry", data)
                self.events_collected_count += 1
                self.last_collection_time = datetime.now(timezone.utc)
            except Exception:
                pass
            await asyncio.sleep(10)

    async def _winevents_loop(self):
        """Polls and ingests genuine Windows Security, System, and Application logs."""
        while self.running:
            try:
                raw_events = await asyncio.to_thread(self.win_events.collect_events)
                for e in raw_events:
                    payload = {
                        "endpoint_id": self.endpoint_id,
                        "channel": e.get("channel", "Security"),
                        "event_id": e.get("event_id", 0),
                        "record_id": e.get("record_id", 0),
                        "provider_name": e.get("provider_name", ""),
                        "computer_name": e.get("computer_name", self.hostname),
                        "time_generated": e.get("time_generated", int(time.time() * 1000)),
                        "level": e.get("level", "Information"),
                        "task_category": e.get("task_category", ""),
                        "message": e.get("message", ""),
                        "event_data": e.get("event_data", {}),
                        "raw_xml": None,
                    }
                    await event_queue.put("windows_event", payload)
                    self.events_collected_count += 1
                    self.last_collection_time = datetime.now(timezone.utc)
            except Exception:
                pass
            await asyncio.sleep(5)

    async def _fim_loop(self):
        """Scans protected directories for file creations, modifications, and deletions."""
        while self.running:
            try:
                fim_events = await asyncio.to_thread(self.fim.scan_for_changes)
                for fe in fim_events:
                    fe["endpoint_id"] = self.endpoint_id
                    await event_queue.put("fim_event", fe)
                    self.events_collected_count += 1
                    self.last_collection_time = datetime.now(timezone.utc)
            except Exception:
                pass
            await asyncio.sleep(10)

    async def _monitors_loop(self):
        """Monitors process lifecycles, active TCP/UDP sockets, registry persistence, and USB devices."""
        while self.running:
            try:
                # 1. Process activity
                procs = await asyncio.to_thread(self.monitors.scan_processes)
                for p in procs:
                    p["endpoint_id"] = self.endpoint_id
                    await event_queue.put("process_event", p)
                    self.events_collected_count += 1

                # 2. Outbound sockets
                sockets = await asyncio.to_thread(self.monitors.scan_network_sockets)
                for s in sockets:
                    s["endpoint_id"] = self.endpoint_id
                    await event_queue.put("network_event", s)
                    self.events_collected_count += 1

                # 3. Registry persistence
                reg_changes = await asyncio.to_thread(self.monitors.scan_registry)
                for r in reg_changes:
                    r["endpoint_id"] = self.endpoint_id
                    await event_queue.put("registry_event", r)
                    self.events_collected_count += 1

                # 4. USB device insertions
                usb_events = await asyncio.to_thread(self.monitors.scan_usb_devices)
                for u in usb_events:
                    u["endpoint_id"] = self.endpoint_id
                    await event_queue.put("usb_event", u)
                    self.events_collected_count += 1

                if procs or sockets or reg_changes or usb_events:
                    self.last_collection_time = datetime.now(timezone.utc)
            except Exception:
                pass
            await asyncio.sleep(10)

    async def _software_loop(self):
        """Discovers and updates installed software applications."""
        while self.running:
            try:
                sw_items = await asyncio.to_thread(self.software.collect_installed_software)
                self.software_count = len(sw_items)
                self.last_software_scan = datetime.now(timezone.utc)
                await event_queue.put("software_inventory", {
                    "endpoint_id": self.endpoint_id,
                    "software": sw_items,
                })
            except Exception:
                pass
            # Run software discovery every 300 seconds (5 minutes)
            await asyncio.sleep(300)

# Global local collector singleton instance
local_collector = LocalCollectorService()
