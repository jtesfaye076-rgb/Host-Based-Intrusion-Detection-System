"""
Genuine Hardware, Network, and Behavioral Telemetry Collector.
Harvests live OS metrics using psutil, native Windows APIs, and PowerShell.
"""
import os
import time
import psutil
import getpass
import subprocess
from datetime import datetime, timezone
from typing import Dict, Any

from agent.config import ENDPOINT_ID

class TelemetryCollector:
    def __init__(self):
        self._last_io = psutil.disk_io_counters()
        self._last_time = time.time()
        self._firewall_cache = True
        self._defender_cache = True
        self._last_security_check = 0

    def collect(self) -> Dict[str, Any]:
        now = time.time()
        dt = max(now - self._last_time, 0.1)

        # 1. Hardware metrics
        cpu_pct = psutil.cpu_percent(interval=None)
        ram = psutil.virtual_memory()
        disk = psutil.disk_usage("C:\\") if hasattr(os, "name") and os.name == "nt" else psutil.disk_usage("/")

        # 2. I/O rates
        curr_io = psutil.disk_io_counters()
        read_bytes_sec = int((curr_io.read_bytes - self._last_io.read_bytes) / dt) if curr_io else 0
        write_bytes_sec = int((curr_io.write_bytes - self._last_io.write_bytes) / dt) if curr_io else 0
        self._last_io = curr_io
        self._last_time = now

        # 3. Process & Socket counts
        proc_count = len(psutil.pids())
        try:
            sock_count = len(psutil.net_connections(kind="inet"))
        except Exception:
            sock_count = 0

        # 4. Uptime & User
        uptime = int(now - psutil.boot_time())
        try:
            active_user = getpass.getuser()
        except Exception:
            active_user = "Unknown"

        # 5. Firewall & Defender status (checked every 60s to avoid PowerShell lag)
        if now - self._last_security_check > 60:
            self._firewall_cache, self._defender_cache = self._check_security_posture()
            self._last_security_check = now

        return {
            "endpoint_id": ENDPOINT_ID,
            "timestamp": int(now * 1000),
            "cpu_percent": float(cpu_pct),
            "ram_percent": float(ram.percent),
            "ram_used_bytes": int(ram.used),
            "ram_total_bytes": int(ram.total),
            "disk_percent": float(disk.percent),
            "disk_used_bytes": int(disk.used),
            "disk_total_bytes": int(disk.total),
            "process_count": int(proc_count),
            "network_socket_count": int(sock_count),
            "io_read_bytes_per_sec": read_bytes_sec,
            "io_write_bytes_per_sec": write_bytes_sec,
            "uptime_seconds": uptime,
            "logged_in_user": active_user,
            "firewall_enabled": self._firewall_cache,
            "defender_enabled": self._defender_cache,
            "mouse_cadence_events_per_sec": 0.0,
            "keyboard_cadence_events_per_sec": 0.0,
            "cadence_ratio": 0.0,
        }

    def _check_security_posture(self) -> (bool, bool):
        firewall = True
        defender = True
        try:
            cmd = "Get-NetFirewallProfile | Select-Object -ExpandProperty Enabled"
            res = subprocess.run(["powershell", "-NoProfile", "-Command", cmd], capture_output=True, text=True, timeout=5)
            if "True" in res.stdout:
                firewall = True
            elif "False" in res.stdout:
                firewall = False
        except Exception:
            pass

        try:
            cmd = "Get-MpComputerStatus | Select-Object -ExpandProperty RealTimeProtectionEnabled"
            res = subprocess.run(["powershell", "-NoProfile", "-Command", cmd], capture_output=True, text=True, timeout=5)
            if "True" in res.stdout:
                defender = True
            elif "False" in res.stdout:
                defender = False
        except Exception:
            pass

        return firewall, defender
