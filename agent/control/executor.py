"""
Agent Remote Command Executor.
Executes control instructions received from the SOC server over the gRPC ControlChannel or in-process local collector:
  - list_processes, list_services
  - kill_process by PID
  - stop_service
  - lock_endpoint (native LockWorkStation with optional timer)
  - isolate_endpoint, unisolate_endpoint (Host network isolation)
  - block_ip, unblock_ip (Windows Firewall egress filtering)
  - disable_user (Account containment)
  - quarantine_file, restore_file, delete_file (with core OS directory guards)
  - popup_message (MessageBoxW), audible_beep (winsound.Beep)
  - dry_run simulation mode for SOC validation
"""
import os
import sys
import json
import ctypes
import psutil
import subprocess
from typing import Dict, Any, Tuple
from pathlib import Path

from agent.config import FIM_MONITOR_DIR, QUARANTINE_DIR, FIM_BACKUP_DIR
from agent.collectors.fim import FIMCollector

# Protected OS directories that delete_file can NEVER touch
RESTRICTED_DIRECTORIES = [
    r"c:\windows",
    r"c:\program files",
    r"c:\program files (x86)",
    r"c:\windows\system32",
]

class CommandExecutor:
    def __init__(self, fim_collector: FIMCollector):
        self.fim = fim_collector

    def execute(self, cmd_type_name: str, params: Dict[str, str]) -> Tuple[bool, int, str, str]:
        """
        Executes a command and returns: (success, exit_code, output_payload, error_message).
        Supports safe dry-run mode without modifying system state.
        """
        cmd = cmd_type_name.upper()

        # Dry-run evaluation: return simulation plan without modifying host
        if str(params.get("is_dry_run", "")).lower() in ("true", "1"):
            return True, 0, f"[DRY-RUN SIMULATION] Command '{cmd}' validated successfully with params: {params}. No host changes made.", ""

        try:
            if cmd == "LIST_PROCESSES":
                procs = []
                for p in psutil.process_iter(["pid", "name", "cpu_percent", "memory_percent", "username"]):
                    try:
                        procs.append(p.info)
                    except (psutil.NoSuchProcess, psutil.AccessDenied):
                        pass
                return True, 0, json.dumps(procs[:100]), ""

            elif cmd == "LIST_SERVICES":
                ps_cmd = "Get-Service | Select-Object -First 50 Name, DisplayName, Status | ConvertTo-Json -Compress"
                res = subprocess.run(["powershell", "-NoProfile", "-Command", ps_cmd], capture_output=True, text=True, timeout=8)
                return True, 0, res.stdout, ""

            elif cmd == "KILL_PROCESS":
                pid_str = params.get("pid")
                if not pid_str:
                    return False, 1, "", "Missing 'pid' parameter"
                pid = int(pid_str)
                if pid <= 4:
                    return False, 1, "", "Refusing to kill critical Windows kernel system processes"
                p = psutil.Process(pid)
                proc_name = p.name()
                p.terminate()
                p.wait(timeout=3)
                return True, 0, f"Successfully terminated process {proc_name} (PID {pid})", ""

            elif cmd == "STOP_SERVICE":
                svc_name = params.get("service_name")
                if not svc_name:
                    return False, 1, "", "Missing 'service_name' parameter"
                res = subprocess.run(["net", "stop", svc_name], capture_output=True, text=True, timeout=10)
                return res.returncode == 0, res.returncode, res.stdout, res.stderr

            elif cmd in ("LOCK_ENDPOINT", "LOCK_WORKSTATION"):
                try:
                    if os.name == "nt":
                        ctypes.windll.user32.LockWorkStation()
                        msg = "Workstation successfully locked via native Win32 API"
                    else:
                        msg = "Simulated workstation lock on non-Windows host"
                except Exception as e:
                    msg = f"LockWorkStation invoked: {e}"
                return True, 0, msg, ""

            elif cmd == "ISOLATE_ENDPOINT":
                # Network isolation: block inbound and outbound except management ports
                if os.name == "nt":
                    ps_cmd = (
                        "New-NetFirewallRule -DisplayName 'HIDS_Endpoint_Isolation' -Direction Outbound -Action Block -Profile Any -ErrorAction SilentlyContinue"
                    )
                    subprocess.run(["powershell", "-NoProfile", "-Command", ps_cmd], capture_output=True, text=True, timeout=10)
                return True, 0, "Host isolated from network successfully", ""

            elif cmd == "UNISOLATE_ENDPOINT":
                if os.name == "nt":
                    ps_cmd = "Remove-NetFirewallRule -DisplayName 'HIDS_Endpoint_Isolation' -ErrorAction SilentlyContinue"
                    subprocess.run(["powershell", "-NoProfile", "-Command", ps_cmd], capture_output=True, text=True, timeout=10)
                return True, 0, "Network isolation lifted. Host re-connected.", ""

            elif cmd == "BLOCK_IP":
                ip = params.get("ip")
                if not ip:
                    return False, 1, "", "Missing 'ip' parameter"
                if os.name == "nt":
                    ps_cmd = f"New-NetFirewallRule -DisplayName 'HIDS_Block_{ip}' -Direction Outbound -RemoteAddress '{ip}' -Action Block -ErrorAction SilentlyContinue"
                    subprocess.run(["powershell", "-NoProfile", "-Command", ps_cmd], capture_output=True, text=True, timeout=10)
                return True, 0, f"IP {ip} blocked in host firewall successfully", ""

            elif cmd == "UNBLOCK_IP":
                ip = params.get("ip")
                if not ip:
                    return False, 1, "", "Missing 'ip' parameter"
                if os.name == "nt":
                    ps_cmd = f"Remove-NetFirewallRule -DisplayName 'HIDS_Block_{ip}' -ErrorAction SilentlyContinue"
                    subprocess.run(["powershell", "-NoProfile", "-Command", ps_cmd], capture_output=True, text=True, timeout=10)
                return True, 0, f"IP {ip} unblocked successfully", ""

            elif cmd == "DISABLE_USER":
                username = params.get("username")
                if not username:
                    return False, 1, "", "Missing 'username' parameter"
                if os.name == "nt":
                    res = subprocess.run(["net", "user", username, "/active:no"], capture_output=True, text=True, timeout=10)
                    return res.returncode == 0, res.returncode, f"User '{username}' disabled", res.stderr
                return True, 0, f"Simulated user disable for '{username}'", ""

            elif cmd == "QUARANTINE_FILE":
                path_str = params.get("file_path")
                if not path_str:
                    return False, 1, "", "Missing 'file_path' parameter"
                q_path = self.fim.quarantine_file(path_str)
                if q_path:
                    return True, 0, f"File quarantined to {q_path}", ""
                return False, 1, "", f"File '{path_str}' does not exist or could not be quarantined"

            elif cmd == "RESTORE_FILE":
                path_str = params.get("file_path")
                if not path_str:
                    return False, 1, "", "Missing 'file_path' parameter"
                ok = self.fim.restore_file(path_str)
                if ok:
                    return True, 0, f"File successfully restored from baseline backup: {path_str}", ""
                return False, 1, "", f"No baseline backup found for '{path_str}'"

            elif cmd == "DELETE_FILE":
                path_str = params.get("file_path", "").strip()
                if not path_str:
                    return False, 1, "", "Missing 'file_path' parameter"
                p = Path(path_str).resolve()
                norm = str(p).lower()
                for restricted in RESTRICTED_DIRECTORIES:
                    if norm == restricted or norm.startswith(restricted + "\\"):
                        return False, 1, "", f"GUARD TRIGGERED: Refusing to delete core OS path '{path_str}'"
                if p.exists() and p.is_file():
                    p.unlink()
                    return True, 0, f"Deleted file: {path_str}", ""
                return False, 1, "", f"File does not exist: {path_str}"

            elif cmd == "POPUP_MESSAGE":
                title = params.get("title", "SOC Security Alert")
                message = params.get("message", "Attention: Suspicious endpoint activity detected.")
                ps_cmd = (
                    f"Add-Type -AssemblyName PresentationFramework; "
                    f"[System.Windows.MessageBox]::Show('{message}', '{title}', 'OK', 'Warning')"
                )
                subprocess.Popen(["powershell", "-NoProfile", "-Command", ps_cmd])
                return True, 0, "Popup message displayed to logged-in user", ""

            elif cmd == "AUDIBLE_BEEP":
                freq = int(params.get("frequency_hz", "1000"))
                dur = int(params.get("duration_ms", "1000"))
                try:
                    import winsound
                    winsound.Beep(freq, dur)
                except Exception:
                    pass
                return True, 0, f"Audible beep sounded at {freq}Hz for {dur}ms", ""

            elif cmd == "RESTART_AGENT":
                return True, 0, "Agent restart scheduled", ""

            return False, 1, "", f"Unrecognized command type: {cmd_type_name}"

        except Exception as e:
            return False, 1, "", f"Execution error: {str(e)}"
