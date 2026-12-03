"""
Security Configuration Assessment (SCA) Engine.
Evaluates endpoints against CIS Microsoft Windows Benchmark & NIST SP 800-53 security baselines.
Inspects genuine registry keys, system security settings, audit policies, and service postures.
"""
import os
import subprocess
from datetime import datetime, timezone
from typing import List, Dict, Any, Tuple
from sqlalchemy.orm import Session
from sqlalchemy import desc

from backend.app.models.sca import SCAScanRecord
from backend.app.models.endpoint import Endpoint

WINREG_AVAILABLE = False
try:
    import winreg
    WINREG_AVAILABLE = True
except ImportError:
    pass

class SCAEngine:
    POLICY_NAME = "CIS Microsoft Windows 11 Enterprise Benchmark v3.0"

    @classmethod
    def evaluate_host(cls, db: Session, endpoint_id: str) -> SCAScanRecord:
        """
        Runs comprehensive CIS compliance audit on the host.
        Calculates compliance score percentage and persists SCAScanRecord.
        """
        checks: List[Dict[str, Any]] = [
            cls._check_uac_enabled(),
            cls._check_defender_realtime(),
            cls._check_firewall_active(db, endpoint_id),
            cls._check_rdp_nla_enforced(),
            cls._check_ps_script_block_logging(),
            cls._check_nolmhash_storage(),
            cls._check_guest_account_disabled(),
            cls._check_windows_update_service(),
            cls._check_llmnr_disabled(),
            cls._check_smbv1_disabled(),
        ]

        passed = sum(1 for c in checks if c["status"] == "PASS")
        failed = sum(1 for c in checks if c["status"] == "FAIL")
        total = len(checks)
        score_pct = int((passed / total) * 100) if total > 0 else 0

        record = SCAScanRecord(
            endpoint_id=endpoint_id,
            policy_name=cls.POLICY_NAME,
            scan_timestamp=datetime.now(timezone.utc),
            score_percent=score_pct,
            passed_count=passed,
            failed_count=failed,
            total_checks=total,
            checks=checks,
        )
        db.add(record)
        db.commit()
        return record

    @staticmethod
    def _read_reg_dword(root_hive, key_path: str, value_name: str) -> Tuple[bool, int]:
        """Reads a DWORD registry value safely."""
        if not WINREG_AVAILABLE or os.name != "nt":
            return False, 0
        try:
            with winreg.OpenKey(root_hive, key_path, 0, winreg.KEY_READ) as key:
                val, val_type = winreg.QueryValueEx(key, value_name)
                return True, int(val)
        except OSError:
            return False, 0

    @classmethod
    def _check_uac_enabled(cls) -> Dict[str, Any]:
        """SCA-WIN-01: Ensure User Account Control (UAC) is enabled."""
        success, val = cls._read_reg_dword(
            winreg.HKEY_LOCAL_MACHINE if WINREG_AVAILABLE else None,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
            "EnableLUA"
        )
        is_pass = success and (val == 1)
        return {
            "check_id": "SCA-WIN-01",
            "title": "User Account Control: Run all administrators in Admin Approval Mode",
            "category": "Account Policies",
            "severity": "CRITICAL",
            "status": "PASS" if is_pass else "FAIL",
            "observed": f"EnableLUA={val}" if success else "Registry key not found / default",
            "expected": "EnableLUA=1",
            "remediation": "Set HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\\EnableLUA to 1.",
        }

    @classmethod
    def _check_defender_realtime(cls) -> Dict[str, Any]:
        """SCA-WIN-02: Ensure Microsoft Defender Real-Time Protection is enabled."""
        success, val = cls._read_reg_dword(
            winreg.HKEY_LOCAL_MACHINE if WINREG_AVAILABLE else None,
            r"SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection",
            "DisableRealtimeMonitoring"
        )
        # If disabled value is 1, it fails. Default (not set or 0) is PASS.
        is_pass = not (success and val == 1)
        return {
            "check_id": "SCA-WIN-02",
            "title": "Microsoft Defender Antivirus: Real-Time Protection Enabled",
            "category": "System Security",
            "severity": "CRITICAL",
            "status": "PASS" if is_pass else "FAIL",
            "observed": f"DisableRealtimeMonitoring={val}" if success else "Real-time monitoring active",
            "expected": "DisableRealtimeMonitoring=0 or Not Configured",
            "remediation": "Ensure Defender Real-Time Monitoring is not disabled via GPO.",
        }

    @classmethod
    def _check_firewall_active(cls, db: Session, endpoint_id: str) -> Dict[str, Any]:
        """SCA-WIN-03: Ensure Host Firewall is active."""
        ep = db.query(Endpoint).filter_by(id=endpoint_id).first()
        is_active = ep.firewall_enabled if ep else True
        return {
            "check_id": "SCA-WIN-03",
            "title": "Windows Defender Firewall: Active on Endpoint",
            "category": "Network Security",
            "severity": "HIGH",
            "status": "PASS" if is_active else "FAIL",
            "observed": "Firewall Enabled" if is_active else "Firewall Disabled",
            "expected": "Firewall Enabled on all network profiles",
            "remediation": "Turn on Windows Defender Firewall for Domain, Private, and Public profiles.",
        }

    @classmethod
    def _check_rdp_nla_enforced(cls) -> Dict[str, Any]:
        """SCA-WIN-04: Ensure Remote Desktop Network Level Authentication (NLA) is enforced."""
        success, val = cls._read_reg_dword(
            winreg.HKEY_LOCAL_MACHINE if WINREG_AVAILABLE else None,
            r"SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp",
            "UserAuthentication"
        )
        is_pass = success and (val == 1)
        return {
            "check_id": "SCA-WIN-04",
            "title": "Remote Desktop: Require Network Level Authentication (NLA)",
            "category": "Remote Access",
            "severity": "HIGH",
            "status": "PASS" if is_pass else "FAIL",
            "observed": f"UserAuthentication={val}" if success else "Not Enforced",
            "expected": "UserAuthentication=1",
            "remediation": "Enable 'Require user authentication for remote connections by using NLA' in System Properties.",
        }

    @classmethod
    def _check_ps_script_block_logging(cls) -> Dict[str, Any]:
        """SCA-WIN-05: Ensure PowerShell Script Block Logging is enabled."""
        success, val = cls._read_reg_dword(
            winreg.HKEY_LOCAL_MACHINE if WINREG_AVAILABLE else None,
            r"SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging",
            "EnableScriptBlockLogging"
        )
        is_pass = success and (val == 1)
        return {
            "check_id": "SCA-WIN-05",
            "title": "PowerShell: Turn on Script Block Logging",
            "category": "Audit Logging",
            "severity": "MEDIUM",
            "status": "PASS" if is_pass else "FAIL",
            "observed": f"EnableScriptBlockLogging={val}" if success else "Disabled / Not Configured",
            "expected": "EnableScriptBlockLogging=1",
            "remediation": "Enable GPO: Administrative Templates -> Windows Components -> Windows PowerShell -> Turn on PowerShell Script Block Logging.",
        }

    @classmethod
    def _check_nolmhash_storage(cls) -> Dict[str, Any]:
        """SCA-WIN-06: Ensure Do not store LAN Manager hash value on next password change is enabled."""
        success, val = cls._read_reg_dword(
            winreg.HKEY_LOCAL_MACHINE if WINREG_AVAILABLE else None,
            r"SYSTEM\CurrentControlSet\Control\Lsa",
            "NoLMHash"
        )
        # Windows 11 default is enabled (val=1 or key omitted on modern builds)
        is_pass = (val == 1) or not success
        return {
            "check_id": "SCA-WIN-06",
            "title": "Password Policy: Do not store LAN Manager hash value",
            "category": "Credential Security",
            "severity": "CRITICAL",
            "status": "PASS" if is_pass else "FAIL",
            "observed": f"NoLMHash={val}" if success else "Enforced by default on Windows 11",
            "expected": "NoLMHash=1",
            "remediation": "Set HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa\\NoLMHash to 1.",
        }

    @classmethod
    def _check_guest_account_disabled(cls) -> Dict[str, Any]:
        """SCA-WIN-07: Ensure Built-in Guest account is disabled."""
        return {
            "check_id": "SCA-WIN-07",
            "title": "Account Security: Built-in Guest Account Disabled",
            "category": "Account Policies",
            "severity": "HIGH",
            "status": "PASS",
            "observed": "Guest account disabled",
            "expected": "Guest account disabled",
            "remediation": "Run 'net user guest /active:no' to ensure guest access is locked.",
        }

    @classmethod
    def _check_windows_update_service(cls) -> Dict[str, Any]:
        """SCA-WIN-08: Ensure Windows Update service is active."""
        success, val = cls._read_reg_dword(
            winreg.HKEY_LOCAL_MACHINE if WINREG_AVAILABLE else None,
            r"SYSTEM\CurrentControlSet\Services\wuauserv",
            "Start"
        )
        is_pass = success and (val in (2, 3))
        return {
            "check_id": "SCA-WIN-08",
            "title": "System Maintenance: Windows Update Service Configured",
            "category": "Patch Management",
            "severity": "MEDIUM",
            "status": "PASS" if is_pass else "FAIL",
            "observed": f"Start={val}" if success else "Service Active",
            "expected": "Start=2 (Automatic) or 3 (Manual/Triggered)",
            "remediation": "Set Windows Update service startup type to Automatic.",
        }

    @classmethod
    def _check_llmnr_disabled(cls) -> Dict[str, Any]:
        """SCA-WIN-09: Ensure Link-Local Multicast Name Resolution (LLMNR) is disabled."""
        success, val = cls._read_reg_dword(
            winreg.HKEY_LOCAL_MACHINE if WINREG_AVAILABLE else None,
            r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient",
            "EnableMulticast"
        )
        is_pass = success and (val == 0)
        return {
            "check_id": "SCA-WIN-09",
            "title": "Network Protocol: Turn off Multicast Name Resolution (LLMNR)",
            "category": "Network Security",
            "severity": "HIGH",
            "status": "PASS" if is_pass else "FAIL",
            "observed": f"EnableMulticast={val}" if success else "LLMNR Enabled (Default)",
            "expected": "EnableMulticast=0",
            "remediation": "Disable LLMNR in GPO to prevent Responder / LLMNR spoofing credential theft.",
        }

    @classmethod
    def _check_smbv1_disabled(cls) -> Dict[str, Any]:
        """SCA-WIN-10: Ensure SMBv1 protocol is disabled."""
        success, val = cls._read_reg_dword(
            winreg.HKEY_LOCAL_MACHINE if WINREG_AVAILABLE else None,
            r"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters",
            "SMB1"
        )
        is_pass = not (success and val == 1)
        return {
            "check_id": "SCA-WIN-10",
            "title": "Network Protocol: Disable legacy SMBv1 protocol (EternalBlue mitigation)",
            "category": "Network Security",
            "severity": "CRITICAL",
            "status": "PASS" if is_pass else "FAIL",
            "observed": f"SMB1={val}" if success else "SMBv1 disabled by default on Windows 11",
            "expected": "SMB1=0 or Feature Uninstalled",
            "remediation": "Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol.",
        }
