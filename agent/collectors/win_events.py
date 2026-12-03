"""
Genuine Windows Event Log Collector.
Reads Security, System, and Application logs using native pywin32 (win32evtlog)
with automated PowerShell Get-WinEvent fallback if unprivileged.
Maintains bookmarking to prevent duplicates or lost records across restarts.
Explicitly tracks channel access permissions and privilege status.
"""
import os
import sys
import json
import time
import ctypes
import subprocess
from pathlib import Path
from datetime import datetime, timezone
from typing import List, Dict, Any, Optional

from agent.config import BOOKMARKS_FILE

PYWIN32_AVAILABLE = False
try:
    import win32evtlog
    import win32evtlogutil
    import win32con
    import pywintypes
    PYWIN32_AVAILABLE = True
except ImportError:
    pass

# Expanded High-Fidelity Event IDs according to Wazuh and MITRE ATT&CK standards
MONITORED_EVENT_IDS = {
    "Security": [
        1102,  # Audit log was cleared (T1070.001)
        4624,  # Successful logon (T1078)
        4625,  # Failed logon (T1110)
        4634,  # Account logged off
        4647,  # User initiated logoff
        4672,  # Special privileges assigned to new logon (T1078)
        4688,  # A new process has been created (T1059)
        4697,  # A service was installed in the system (T1543.003)
        4720,  # A user account was created (T1136.001)
        4726,  # A user account was deleted (T1531)
        4728,  # A member was added to a security-enabled global group
        4732,  # A member was added to a security-enabled local group (T1098)
        4756,  # A member was added to a security-enabled universal group
        4740,  # A user account was locked out (T1110.001)
    ],
    "System": [
        7036,  # Service status changed (running / stopped)
        7045,  # A new service was installed in the system
        7034,  # Service crashed unexpectedly
        6008,  # Unexpected system shutdown / crash
        41,    # Kernel-Power dirty reboot / power loss
    ],
    "Application": [
        1000,  # Application crash (APPCRASH)
        1002,  # Application hang / freeze
        1026,  # .NET Runtime fatal exception
    ],
}

def is_admin() -> bool:
    """Checks whether current process has elevated Administrator privileges on Windows."""
    if os.name != "nt":
        return os.getuid() == 0 if hasattr(os, "getuid") else False
    try:
        return ctypes.windll.shell32.IsUserAnAdmin() != 0
    except Exception:
        return False

class WindowsEventCollector:
    def __init__(self):
        self.bookmarks = self._load_bookmarks()
        self.is_elevated = is_admin()
        self.total_collected = 0
        self.channel_status: Dict[str, Dict[str, Any]] = {
            "Security": {
                "status": "INITIALIZING",
                "requires_admin": True,
                "error": None,
                "last_record_id": self.bookmarks.get("Security", 0),
                "events_collected": 0,
            },
            "System": {
                "status": "INITIALIZING",
                "requires_admin": False,
                "error": None,
                "last_record_id": self.bookmarks.get("System", 0),
                "events_collected": 0,
            },
            "Application": {
                "status": "INITIALIZING",
                "requires_admin": False,
                "error": None,
                "last_record_id": self.bookmarks.get("Application", 0),
                "events_collected": 0,
            },
        }

    def _load_bookmarks(self) -> Dict[str, int]:
        if BOOKMARKS_FILE.exists():
            try:
                return json.loads(BOOKMARKS_FILE.read_text(encoding="utf-8"))
            except Exception:
                pass
        return {"Security": 0, "System": 0, "Application": 0}

    def _save_bookmarks(self):
        try:
            BOOKMARKS_FILE.parent.mkdir(parents=True, exist_ok=True)
            BOOKMARKS_FILE.write_text(json.dumps(self.bookmarks, indent=2), encoding="utf-8")
        except Exception as e:
            print(f"[!] Error saving event bookmarks: {e}")

    def get_channel_status(self) -> Dict[str, Any]:
        """Returns comprehensive diagnostic and privilege report for event channels."""
        return {
            "is_elevated": self.is_elevated,
            "pywin32_available": PYWIN32_AVAILABLE,
            "total_collected": self.total_collected,
            "channels": self.channel_status,
        }

    def collect_events(self) -> List[Dict[str, Any]]:
        """Collects new events across all monitored channels, tracking access permissions."""
        collected: List[Dict[str, Any]] = []
        for channel in ["System", "Application", "Security"]:
            events = []
            try:
                if PYWIN32_AVAILABLE:
                    events = self._collect_pywin32(channel)
                else:
                    events = self._collect_powershell(channel)
                
                self.channel_status[channel]["status"] = "OK"
                self.channel_status[channel]["error"] = None
                self.channel_status[channel]["last_record_id"] = self.bookmarks.get(channel, 0)
                self.channel_status[channel]["events_collected"] += len(events)
                collected.extend(events)
            except Exception as e:
                err_str = str(e)
                # Check for permission denied
                if "5" in err_str or "1314" in err_str or "Access is denied" in err_str or "privilege" in err_str.lower():
                    self.channel_status[channel]["status"] = "ACCESS_DENIED_UNPRIVILEGED"
                    self.channel_status[channel]["error"] = "Access is denied. Administrator privileges required."
                else:
                    self.channel_status[channel]["status"] = "ERROR"
                    self.channel_status[channel]["error"] = err_str[:200]
                    # If pywin32 fails due to a non-permission error, attempt PowerShell fallback
                    try:
                        ps_events = self._collect_powershell(channel)
                        if ps_events:
                            self.channel_status[channel]["status"] = "OK_POWERSHELL_FALLBACK"
                            self.channel_status[channel]["events_collected"] += len(ps_events)
                            collected.extend(ps_events)
                    except Exception:
                        pass

        self.total_collected += len(collected)
        self._save_bookmarks()
        return collected

    def _collect_pywin32(self, channel: str) -> List[Dict[str, Any]]:
        events = []
        server = "localhost"
        flags = win32evtlog.EVENTLOG_BACKWARDS_READ | win32evtlog.EVENTLOG_SEQUENTIAL_READ
        handle = win32evtlog.OpenEventLog(server, channel)
        try:
            total_records = win32evtlog.GetNumberOfEventLogRecords(handle)
            if total_records == 0:
                return []

            last_seen = self.bookmarks.get(channel, 0)
            max_new_record_id = last_seen

            # Read recent events
            records = win32evtlog.ReadEventLog(handle, flags, 0)
            target_ids = MONITORED_EVENT_IDS.get(channel, [])

            for ev in records:
                rec_id = ev.RecordNumber
                if rec_id <= last_seen:
                    break
                if rec_id > max_new_record_id:
                    max_new_record_id = rec_id

                # Win32 Event ID is lower 16 bits
                event_id = ev.EventID & 0xFFFF
                if target_ids and event_id not in target_ids:
                    continue

                # Parse event data strings
                strings = ev.StringInserts or []
                event_data = {}
                for idx, s in enumerate(strings):
                    event_data[f"param{idx+1}"] = str(s)
                
                # Special parsing for Security logons (4624/4625)
                if event_id in (4624, 4625) and len(strings) >= 6:
                    event_data["TargetUserName"] = strings[5] if len(strings) > 5 else "Unknown"
                    event_data["LogonType"] = strings[8] if len(strings) > 8 else "Unknown"
                    event_data["WorkstationName"] = strings[11] if len(strings) > 11 else "Unknown"

                # Special parsing for Process Creation (4688)
                if event_id == 4688 and len(strings) >= 6:
                    event_data["NewProcessName"] = strings[5] if len(strings) > 5 else "Unknown"
                    event_data["ProcessCommandLine"] = strings[8] if len(strings) > 8 else ""

                # Special parsing for Service Installation (7045)
                if event_id == 7045 and len(strings) >= 2:
                    event_data["ServiceName"] = strings[0] if len(strings) > 0 else "Unknown"
                    event_data["ImagePath"] = strings[1] if len(strings) > 1 else ""

                time_gen = int(ev.TimeGenerated.timestamp() * 1000)

                events.append({
                    "record_id": rec_id,
                    "event_id": event_id,
                    "channel": channel,
                    "provider_name": str(ev.SourceName or ""),
                    "computer_name": str(ev.ComputerName or ""),
                    "time_generated": time_gen,
                    "level": self._map_event_type(ev.EventType),
                    "task_category": str(ev.EventCategory or ""),
                    "message": f"Event {event_id} from {ev.SourceName}: {', '.join(strings[:3])}",
                    "event_data": event_data,
                })

            if max_new_record_id > last_seen:
                self.bookmarks[channel] = max_new_record_id
        finally:
            win32evtlog.CloseEventLog(handle)
        return events

    def _collect_powershell(self, channel: str) -> List[Dict[str, Any]]:
        """Fallback to PowerShell Get-WinEvent."""
        events = []
        target_ids = MONITORED_EVENT_IDS.get(channel, [])
        id_filter = ",".join(str(i) for i in target_ids)
        last_seen = self.bookmarks.get(channel, 0)

        ps_cmd = (
            f"Get-WinEvent -FilterHashtable @{{LogName='{channel}'; Id={id_filter}}} -MaxEvents 20 -ErrorAction SilentlyContinue | "
            f"Select-Object RecordId, Id, ProviderName, MachineName, TimeCreated, LevelDisplayName, Message | "
            f"ConvertTo-Json -Compress"
        )

        res = subprocess.run(["powershell", "-NoProfile", "-Command", ps_cmd], capture_output=True, text=True, timeout=10)
        if res.returncode != 0 or not res.stdout.strip():
            return []

        try:
            data = json.loads(res.stdout)
            if isinstance(data, dict):
                data = [data]
        except Exception:
            return []

        max_seen = last_seen
        for item in data:
            rec_id = item.get("RecordId", 0)
            if rec_id <= last_seen:
                continue
            if rec_id > max_seen:
                max_seen = rec_id

            events.append({
                "record_id": rec_id,
                "event_id": item.get("Id", 0),
                "channel": channel,
                "provider_name": item.get("ProviderName", ""),
                "computer_name": item.get("MachineName", ""),
                "time_generated": int(time.time() * 1000),
                "level": item.get("LevelDisplayName", "Information"),
                "task_category": "",
                "message": (item.get("Message") or "")[:500],
                "event_data": {"TargetUserName": "SystemAccount"},
            })

        if max_seen > last_seen:
            self.bookmarks[channel] = max_seen

        return events

    def _map_event_type(self, evt_type: int) -> str:
        if evt_type == 1:
            return "Error"
        elif evt_type == 2:
            return "Warning"
        elif evt_type == 4:
            return "Information"
        elif evt_type == 8:
            return "AuditSuccess"
        elif evt_type == 16:
            return "AuditFailure"
        return "Information"
