"""
Genuine Windows Installed Software & Application Inventory Collector.
Inspects Windows Registry uninstall keys (64-bit & 32-bit hives and per-user keys)
to inventory all installed applications, versions, vendors, and install dates.
"""
import sys
import subprocess
import json
from typing import List, Dict, Any, Set

WINREG_AVAILABLE = False
try:
    import winreg
    WINREG_AVAILABLE = True
except ImportError:
    pass

class SoftwareInventoryCollector:
    def __init__(self):
        self.known_software: Set[str] = set()

    def collect_installed_software(self) -> List[Dict[str, Any]]:
        """
        Discovers all installed applications on the Windows endpoint.
        Returns normalized list of software records.
        """
        software_list: List[Dict[str, Any]] = []
        seen_names: Set[str] = set()

        if WINREG_AVAILABLE:
            registry_targets = [
                # 64-bit applications
                (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Uninstall", "x64"),
                # 32-bit applications on 64-bit OS
                (winreg.HKEY_LOCAL_MACHINE, r"Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Uninstall", "x86"),
                # Current user applications (e.g. Chrome, VSCode, Teams per-user installs)
                (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Uninstall", "User"),
            ]

            for root_hive, subkey_path, arch in registry_targets:
                try:
                    with winreg.OpenKey(root_hive, subkey_path, 0, winreg.KEY_READ) as key:
                        subkey_count, _, _ = winreg.QueryInfoKey(key)
                        for i in range(subkey_count):
                            try:
                                subkey_name = winreg.EnumKey(key, i)
                                with winreg.OpenKey(key, subkey_name, 0, winreg.KEY_READ) as app_key:
                                    app_info = self._extract_app_info(app_key, arch)
                                    if app_info and app_info["name"] not in seen_names:
                                        seen_names.add(app_info["name"])
                                        software_list.append(app_info)
                            except OSError:
                                continue
                except Exception:
                    pass

        # If registry scan returned few/no items (e.g. restricted permissions), fallback to PowerShell Get-Package
        if len(software_list) < 5:
            ps_items = self._collect_powershell()
            for item in ps_items:
                if item["name"] not in seen_names:
                    seen_names.add(item["name"])
                    software_list.append(item)

        self.known_software = seen_names
        return software_list

    def _extract_app_info(self, key_handle, architecture: str) -> Dict[str, Any] | None:
        """Extracts DisplayName, DisplayVersion, Publisher, etc. from a registry key."""
        try:
            display_name = winreg.QueryValueEx(key_handle, "DisplayName")[0]
            if not display_name or not str(display_name).strip():
                return None
            name = str(display_name).strip()

            # Filter out Windows update patches (KBxxxxxx) to focus on full applications
            if name.startswith("KB") and name[2:].isdigit():
                return None

            version = ""
            try:
                version = str(winreg.QueryValueEx(key_handle, "DisplayVersion")[0]).strip()
            except OSError:
                pass

            publisher = ""
            try:
                publisher = str(winreg.QueryValueEx(key_handle, "Publisher")[0]).strip()
            except OSError:
                pass

            install_date = ""
            try:
                install_date = str(winreg.QueryValueEx(key_handle, "InstallDate")[0]).strip()
            except OSError:
                pass

            install_loc = ""
            try:
                install_loc = str(winreg.QueryValueEx(key_handle, "InstallLocation")[0]).strip()
            except OSError:
                pass

            return {
                "name": name,
                "version": version,
                "vendor": publisher,
                "install_date": install_date,
                "install_location": install_loc,
                "architecture": architecture,
            }
        except OSError:
            return None

    def _collect_powershell(self) -> List[Dict[str, Any]]:
        """Fallback querying Get-Package via PowerShell."""
        cmd = (
            "Get-ItemProperty HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\* | "
            "Select-Object DisplayName, DisplayVersion, Publisher, InstallDate | "
            "Where-Object { $_.DisplayName -ne $null } | Select-Object -First 50 | ConvertTo-Json -Compress"
        )
        try:
            res = subprocess.run(["powershell", "-NoProfile", "-Command", cmd], capture_output=True, text=True, timeout=8)
            if res.returncode == 0 and res.stdout.strip():
                data = json.loads(res.stdout)
                if isinstance(data, dict):
                    data = [data]
                return [
                    {
                        "name": str(d.get("DisplayName", "")).strip(),
                        "version": str(d.get("DisplayVersion", "")).strip(),
                        "vendor": str(d.get("Publisher", "")).strip(),
                        "install_date": str(d.get("InstallDate", "")).strip(),
                        "install_location": "",
                        "architecture": "x64",
                    }
                    for d in data
                    if d.get("DisplayName")
                ]
        except Exception:
            pass
        return []
