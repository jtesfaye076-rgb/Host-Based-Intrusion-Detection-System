"""
HIDS Monitors for Processes, Network Sockets, Windows Registry Persistence, and USB Insertions.
"""
import time
import psutil
import subprocess
from typing import Dict, List, Any, Set
from agent.config import ENDPOINT_ID

WINREG_AVAILABLE = False
try:
    import winreg
    WINREG_AVAILABLE = True
except ImportError:
    pass

class HIDSMonitors:
    def __init__(self):
        self.known_pids: Set[int] = set(psutil.pids())
        self.known_sockets: Set[str] = set()
        self.known_registry_keys: Dict[str, str] = {}
        self.known_usb_devices: Set[str] = set()
        self._init_registry_baseline()
        self._init_usb_baseline()

    # ----------------------------------------------------
    # Process Monitor
    # ----------------------------------------------------
    def scan_processes(self) -> List[Dict[str, Any]]:
        events = []
        current_pids = set(psutil.pids())

        # New processes started
        new_pids = current_pids - self.known_pids
        for pid in list(new_pids)[:15]:  # limit to batch of 15 to avoid flood
            try:
                proc = psutil.Process(pid)
                name = proc.name()
                cmdline = " ".join(proc.cmdline()) if proc.cmdline() else ""
                exe = proc.exe()
                username = proc.username() if hasattr(proc, "username") else ""
                ppid = proc.ppid()
                parent_name = psutil.Process(ppid).name() if ppid and psutil.pid_exists(ppid) else ""

                events.append({
                    "endpoint_id": ENDPOINT_ID,
                    "timestamp": int(time.time() * 1000),
                    "event_type": "STARTED",
                    "pid": pid,
                    "ppid": ppid,
                    "process_name": name,
                    "executable_path": exe,
                    "command_line": cmdline[:500],
                    "username": username,
                    "sha256_hash": "",
                    "parent_process_name": parent_name,
                })
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pass

        # Terminated processes
        terminated_pids = self.known_pids - current_pids
        for pid in list(terminated_pids)[:15]:
            events.append({
                "endpoint_id": ENDPOINT_ID,
                "timestamp": int(time.time() * 1000),
                "event_type": "TERMINATED",
                "pid": pid,
                "ppid": None,
                "process_name": "Process Exited",
                "executable_path": None,
                "command_line": None,
                "username": None,
                "sha256_hash": None,
                "parent_process_name": None,
            })

        self.known_pids = current_pids
        return events

    # ----------------------------------------------------
    # Network Outbound Socket Monitor
    # ----------------------------------------------------
    def scan_network_sockets(self) -> List[Dict[str, Any]]:
        events = []
        try:
            connections = psutil.net_connections(kind="inet")
        except Exception:
            return []

        current_socks = set()
        for conn in connections:
            if conn.raddr and conn.status == psutil.CONN_ESTABLISHED:
                sock_key = f"{conn.laddr.ip}:{conn.laddr.port}->{conn.raddr.ip}:{conn.raddr.port}"
                current_socks.add(sock_key)

                if sock_key not in self.known_sockets:
                    pname = ""
                    if conn.pid:
                        try:
                            pname = psutil.Process(conn.pid).name()
                        except Exception:
                            pass

                    events.append({
                        "endpoint_id": ENDPOINT_ID,
                        "timestamp": int(time.time() * 1000),
                        "protocol": "TCP" if conn.type == 1 else "UDP",
                        "local_address": conn.laddr.ip,
                        "local_port": conn.laddr.port,
                        "remote_address": conn.raddr.ip,
                        "remote_port": conn.raddr.port,
                        "pid": conn.pid or 0,
                        "process_name": pname,
                        "connection_state": conn.status,
                    })

        self.known_sockets = current_socks
        return events

    # ----------------------------------------------------
    # Registry Persistence Monitor (Run, RunOnce)
    # ----------------------------------------------------
    def _init_registry_baseline(self):
        if not WINREG_AVAILABLE:
            return
        keys_to_check = [
            (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run", "HKLM"),
            (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run", "HKCU"),
        ]
        for root, subkey, hive_str in keys_to_check:
            try:
                with winreg.OpenKey(root, subkey, 0, winreg.KEY_READ) as k:
                    idx = 0
                    while True:
                        try:
                            val_name, val_data, _ = winreg.EnumValue(k, idx)
                            self.known_registry_keys[f"{hive_str}\\{subkey}\\{val_name}"] = str(val_data)
                            idx += 1
                        except OSError:
                            break
            except Exception:
                pass

    def scan_registry(self) -> List[Dict[str, Any]]:
        if not WINREG_AVAILABLE:
            return []
        events = []
        keys_to_check = [
            (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run", "HKLM"),
            (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run", "HKCU"),
        ]
        current_entries = {}
        for root, subkey, hive_str in keys_to_check:
            try:
                with winreg.OpenKey(root, subkey, 0, winreg.KEY_READ) as k:
                    idx = 0
                    while True:
                        try:
                            val_name, val_data, _ = winreg.EnumValue(k, idx)
                            key_id = f"{hive_str}\\{subkey}\\{val_name}"
                            current_entries[key_id] = str(val_data)
                            if key_id not in self.known_registry_keys:
                                events.append({
                                    "endpoint_id": ENDPOINT_ID,
                                    "timestamp": int(time.time() * 1000),
                                    "hive": hive_str,
                                    "key_path": subkey,
                                    "value_name": val_name,
                                    "value_data": str(val_data),
                                    "change_type": "VALUE_SET",
                                })
                            idx += 1
                        except OSError:
                            break
            except Exception:
                pass

        self.known_registry_keys = current_entries
        return events

    # ----------------------------------------------------
    # USB Device Insertion Monitor (WMI/PowerShell)
    # ----------------------------------------------------
    def _init_usb_baseline(self):
        try:
            ps_cmd = "Get-PnpDevice -PresentOnly | Where-Object { $_.InstanceId -like 'USB*' } | Select-Object -ExpandProperty InstanceId"
            res = subprocess.run(["powershell", "-NoProfile", "-Command", ps_cmd], capture_output=True, text=True, timeout=5)
            if res.returncode == 0:
                self.known_usb_devices = set(res.stdout.splitlines())
        except Exception:
            pass

    def scan_usb_devices(self) -> List[Dict[str, Any]]:
        events = []
        try:
            ps_cmd = "Get-PnpDevice -PresentOnly | Where-Object { $_.InstanceId -like 'USB*' } | Select-Object InstanceId, FriendlyName | ConvertTo-Json -Compress"
            res = subprocess.run(["powershell", "-NoProfile", "-Command", ps_cmd], capture_output=True, text=True, timeout=5)
            if res.returncode != 0 or not res.stdout.strip():
                return []

            import json
            data = json.loads(res.stdout)
            if isinstance(data, dict):
                data = [data]

            current_devs = set()
            for d in data:
                inst_id = d.get("InstanceId", "")
                if not inst_id:
                    continue
                current_devs.add(inst_id)
                if inst_id not in self.known_usb_devices:
                    events.append({
                        "endpoint_id": ENDPOINT_ID,
                        "timestamp": int(time.time() * 1000),
                        "action": "INSERTED",
                        "device_id": inst_id,
                        "description": d.get("FriendlyName", "USB Device"),
                        "serial_number": inst_id.split("\\")[-1] if "\\" in inst_id else "",
                        "vendor_id": "",
                        "product_id": "",
                    })

            self.known_usb_devices = current_devs
        except Exception:
            pass
        return events
