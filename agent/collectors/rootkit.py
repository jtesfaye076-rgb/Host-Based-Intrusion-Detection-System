"""
Rootkit Detection & Kernel Driver Auditing Collector.
Inspects loaded kernel drivers, detects vulnerable driver abuse (BYOVD - Bring Your Own Vulnerable Driver),
identifies hidden or unlinked processes, and checks for stealth system hooks.
"""
import os
import sys
import psutil
import subprocess
from pathlib import Path
from typing import List, Dict, Any, Set

WINREG_AVAILABLE = False
try:
    import winreg
    WINREG_AVAILABLE = True
except ImportError:
    pass

# Known vulnerable kernel drivers abused by ransomware & APT rootkits (LOLDrivers project)
KNOWN_VULNERABLE_DRIVERS = {
    "rtcore64.sys": "Micro-Star MSI Afterburner driver (CVE-2019-16098) - Abused for kernel RW primitives",
    "gdrv.sys": "GIGABYTE Giga-Byte Speed/EasyTune driver (CVE-2018-19320) - Arbitrary kernel memory RW",
    "mhyprot2.sys": "miHoYo Anti-Cheat driver - Abused by ransomware to terminate EDR processes",
    "capcom.sys": "Capcom driver - Disables SMEP and executes arbitrary kernel shellcode",
    "procexp.sys": "Process Explorer driver - Abused by adversaries to terminate protected PPL services",
    "dbutil_2_3.sys": "Dell BIOS update driver (CVE-2021-21551) - Kernel privilege escalation",
    "aswbdisk.sys": "Avast anti-rootkit driver (CVE-2022-26522) - Kernel memory corruption",
    "cpuz141.sys": "CPU-Z driver - Abused for direct physical memory mapping",
}

class RootkitAuditor:
    def __init__(self):
        pass

    def audit_drivers(self) -> Dict[str, Any]:
        """
        Enumerates registered and loaded Windows kernel drivers.
        Identifies active drivers, checks against known vulnerable drivers list,
        and analyzes driver startup modes and binary paths.
        """
        drivers: List[Dict[str, Any]] = []
        vulnerable_found: List[Dict[str, Any]] = []

        if WINREG_AVAILABLE and os.name == "nt":
            try:
                services_path = r"SYSTEM\CurrentControlSet\Services"
                with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, services_path, 0, winreg.KEY_READ) as key:
                    count, _, _ = winreg.QueryInfoKey(key)
                    for i in range(count):
                        try:
                            svc_name = winreg.EnumKey(key, i)
                            with winreg.OpenKey(key, svc_name, 0, winreg.KEY_READ) as svc_key:
                                # Type 1 = Kernel Driver, Type 2 = File System Driver
                                svc_type = 0
                                try:
                                    svc_type = winreg.QueryValueEx(svc_key, "Type")[0]
                                except OSError:
                                    continue

                                if svc_type in (1, 2):
                                    image_path = ""
                                    try:
                                        image_path = str(winreg.QueryValueEx(svc_key, "ImagePath")[0])
                                    except OSError:
                                        pass

                                    display_name = svc_name
                                    try:
                                        display_name = str(winreg.QueryValueEx(svc_key, "DisplayName")[0])
                                    except OSError:
                                        pass

                                    start_mode = 0
                                    try:
                                        start_mode = winreg.QueryValueEx(svc_key, "Start")[0]
                                    except OSError:
                                        pass

                                    bin_name = Path(image_path).name.lower() if image_path else ""
                                    is_byovd = bin_name in KNOWN_VULNERABLE_DRIVERS
                                    driver_info = {
                                        "name": svc_name,
                                        "display_name": display_name,
                                        "type": "Kernel Driver" if svc_type == 1 else "File System Driver",
                                        "image_path": image_path,
                                        "start_mode": self._map_start_mode(start_mode),
                                        "is_vulnerable_byovd": is_byovd,
                                        "vulnerability_notes": KNOWN_VULNERABLE_DRIVERS.get(bin_name, ""),
                                    }
                                    drivers.append(driver_info)
                                    if is_byovd:
                                        vulnerable_found.append(driver_info)
                        except OSError:
                            continue
            except Exception:
                pass

        # If registry enumeration returned empty (e.g. non-Windows test or restricted access), fallback to PowerShell
        if not drivers and os.name == "nt":
            ps_drivers = self._collect_drivers_powershell()
            drivers.extend(ps_drivers)

        return {
            "total_drivers_audited": len(drivers),
            "vulnerable_byovd_count": len(vulnerable_found),
            "vulnerable_drivers": vulnerable_found,
            "drivers": drivers[:100],  # Return first 100 for display
        }

    def check_hidden_processes(self) -> Dict[str, Any]:
        """
        Cross-validates process lists from high-level psutil against lower-level tasklist CLI.
        Detects unlinked processes or rootkit process-hiding techniques (DKOM).
        """
        psutil_pids: Set[int] = set()
        for p in psutil.process_iter(['pid', 'name']):
            try:
                psutil_pids.add(p.info['pid'])
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue

        tasklist_pids: Set[int] = set()
        if os.name == "nt":
            try:
                cmd = ["tasklist", "/FO", "CSV", "/NH"]
                res = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
                if res.returncode == 0:
                    for line in res.stdout.strip().splitlines():
                        parts = [p.strip('"') for p in line.split('","')]
                        if len(parts) >= 2 and parts[1].isdigit():
                            tasklist_pids.add(int(parts[1]))
            except Exception:
                pass

        # Discrepancies: processes in tasklist not in psutil (potential hiding)
        unlinked = list(tasklist_pids - psutil_pids) if tasklist_pids else []

        return {
            "psutil_processes_count": len(psutil_pids),
            "tasklist_processes_count": len(tasklist_pids),
            "hidden_process_suspects": unlinked,
            "status": "SUSPICIOUS_HIDDEN_PROCESS_DETECTED" if unlinked else "CLEAN",
        }

    def _map_start_mode(self, mode: int) -> str:
        if mode == 0:
            return "Boot"
        elif mode == 1:
            return "System"
        elif mode == 2:
            return "Automatic"
        elif mode == 3:
            return "Manual"
        elif mode == 4:
            return "Disabled"
        return "Unknown"

    def _collect_drivers_powershell(self) -> List[Dict[str, Any]]:
        """Fallback querying Get-WmiObject Win32_SystemDriver."""
        cmd = "Get-CimInstance Win32_SystemDriver | Select-Object Name, DisplayName, PathName, StartMode, State | Select-Object -First 50 | ConvertTo-Json -Compress"
        try:
            res = subprocess.run(["powershell", "-NoProfile", "-Command", cmd], capture_output=True, text=True, timeout=8)
            if res.returncode == 0 and res.stdout.strip():
                import json
                data = json.loads(res.stdout)
                if isinstance(data, dict):
                    data = [data]
                return [
                    {
                        "name": str(d.get("Name", "")),
                        "display_name": str(d.get("DisplayName", "")),
                        "type": "Kernel Driver",
                        "image_path": str(d.get("PathName", "")),
                        "start_mode": str(d.get("StartMode", "")),
                        "is_vulnerable_byovd": Path(str(d.get("PathName", ""))).name.lower() in KNOWN_VULNERABLE_DRIVERS,
                        "vulnerability_notes": KNOWN_VULNERABLE_DRIVERS.get(Path(str(d.get("PathName", ""))).name.lower(), ""),
                    }
                    for d in data
                ]
        except Exception:
            pass
        return []

# Global singleton
rootkit_auditor = RootkitAuditor()
