"""
High-Fidelity Rule-Based Detection Engine.
Evaluates deterministic security rules on incoming Windows Event Logs, FIM events,
process executions, active network sockets, and behavioral telemetry according to
MITRE ATT&CK standards and Wazuh detection logic.
"""
import re
from pathlib import Path
from datetime import datetime, timezone, timedelta
from typing import Optional, Dict, Any, List, Tuple
from sqlalchemy.orm import Session
from sqlalchemy import func

from backend.app.models.win_events import WindowsEventRecord
from backend.app.models.monitoring import ProcessEventRecord, NetworkEventRecord
from backend.app.models.anomaly import AnomalyRecord

class RuleEngine:
    @staticmethod
    def _inspect_command_line(proc_name: str, cmd_line: str) -> Tuple[bool, str, str, str]:
        """
        Inspects command lines for malicious or suspicious patterns.
        Returns: (is_suspicious, rule_id, reason, severity)
        """
        proc_lower = (proc_name or "").lower()
        cmd_lower = (cmd_line or "").lower()

        # 1. Ransomware Precursor: Deleting Volume Shadow Copies (MITRE T1490)
        if "vssadmin" in cmd_lower and "delete" in cmd_lower and "shadows" in cmd_lower:
            return True, "RULE-PROC-RANSOM-SHADOW", "Volume shadow copies deletion detected (Ransomware precursor)", "CRITICAL"
        if "wbadmin" in cmd_lower and "delete" in cmd_lower and "catalog" in cmd_lower:
            return True, "RULE-PROC-RANSOM-SHADOW", "Backup catalog deletion detected (Ransomware precursor)", "CRITICAL"

        # 2. Encoded / Obfuscated PowerShell Execution (MITRE T1059.001)
        if "powershell" in proc_lower or "pwsh" in proc_lower:
            if any(flg in cmd_lower for flg in ("-enc", "-encodedcommand", "-e ")):
                return True, "RULE-PROC-PWSH-ENC", "Base64 encoded command execution in PowerShell", "HIGH"
            if any(kw in cmd_lower for kw in ("downloadstring", "downloadfile", "iex(", "invoke-expression")):
                return True, "RULE-PROC-PWSH-IEX", "In-memory script download and execution in PowerShell", "CRITICAL"
            if "bypass" in cmd_lower and ("executionpolicy" in cmd_lower or "-ep" in cmd_lower):
                return True, "RULE-PROC-PWSH-BYPASS", "PowerShell ExecutionPolicy bypass argument detected", "MEDIUM"

        # 3. Living-off-the-Land (LOLBins) Ingress Tool Transfer (MITRE T1105)
        if "certutil" in proc_lower and any(kw in cmd_lower for kw in ("-urlcache", "-split", "-f ")):
            return True, "RULE-PROC-LOLBIN-CERTUTIL", "Certutil utilized as arbitrary web downloader (LOLBin)", "HIGH"
        if "bitsadmin" in proc_lower and "/transfer" in cmd_lower:
            return True, "RULE-PROC-LOLBIN-BITS", "Bitsadmin remote file transfer execution (LOLBin)", "HIGH"

        # 4. Unauthorized User & Privileged Group Tampering (MITRE T1136 / T1078)
        if "net.exe" in proc_lower or "net1.exe" in proc_lower or "net " in cmd_lower:
            if "user " in cmd_lower and "/add" in cmd_lower:
                return True, "RULE-PROC-NET-USERADD", "Local user account creation command executed via CLI", "HIGH"
            if "localgroup" in cmd_lower and "administrators" in cmd_lower and "/add" in cmd_lower:
                return True, "RULE-PROC-NET-ADMINADD", "Unauthorized member added to local Administrators group", "CRITICAL"

        # 5. Privileged Account / Token Enumeration (MITRE T1087 / T1033)
        if "whoami" in proc_lower and any(flg in cmd_lower for flg in ("/priv", "/all", "/groups")):
            return True, "RULE-PROC-RECON-WHOAMI", "Privileged token and group enumeration via whoami", "MEDIUM"

        return False, "", "", "LOW"

    @staticmethod
    def evaluate_windows_event(db: Session, event: WindowsEventRecord) -> List[AnomalyRecord]:
        """Evaluates Windows Event Logs against deterministic security rules."""
        anomalies: List[AnomalyRecord] = []
        event_id = event.event_id
        endpoint_id = event.endpoint_id
        now = datetime.now(timezone.utc)
        data = event.event_data or {}

        # RULE-SEC-1102 / 104: Windows Audit Log Cleared (MITRE ATT&CK T1070.001)
        if event_id in (1102, 104):
            user = data.get("SubjectUserName", data.get("param1", "Unknown User"))
            anomaly = AnomalyRecord(
                endpoint_id=endpoint_id,
                detection_type="RULE",
                rule_id="RULE-SEC-1102",
                title="CRITICAL: Windows Security Audit Log Cleared (Tampering Detected)",
                severity="CRITICAL",
                plain_english_evidence=(
                    f"Windows Security Event Log was intentionally cleared by user '{user}' (Event ID {event_id}). "
                    f"Indicates adversary evasion or anti-forensic log wiping (MITRE ATT&CK T1070.001)."
                ),
                status="OPEN",
                details=data,
            )
            anomalies.append(anomaly)

        # RULE-PROC-4688: Windows Process Creation
        elif event_id == 4688:
            cmd = (data.get("ProcessCommandLine") or data.get("param2") or "")
            new_proc = (data.get("NewProcessName") or data.get("param1") or "")
            subject_user = data.get("SubjectUserName", "Unknown")

            is_suspicious, rule_tag, reason, sev = RuleEngine._inspect_command_line(new_proc, cmd)
            if is_suspicious:
                proc_base = Path(new_proc).name if new_proc else "Process"
                anomaly = AnomalyRecord(
                    endpoint_id=endpoint_id,
                    detection_type="RULE",
                    rule_id=rule_tag,
                    title=f"Suspicious Process Execution: {proc_base}",
                    severity=sev,
                    plain_english_evidence=(
                        f"Detected suspicious command execution: '{cmd[:250]}'. "
                        f"Reason: {reason}. Subject: '{subject_user}'. Event ID: 4688."
                    ),
                    status="OPEN",
                    details=data,
                )
                anomalies.append(anomaly)

        # RULE-SVC-7045 / 4697: New Service Installed (MITRE ATT&CK T1543.003)
        elif event_id in (7045, 4697):
            svc_name = data.get("ServiceName", data.get("param1", "Unknown Service"))
            image_path = data.get("ImagePath", data.get("param2", "Unknown Binary"))
            anomaly = AnomalyRecord(
                endpoint_id=endpoint_id,
                detection_type="RULE",
                rule_id="RULE-SVC-7045",
                title=f"New System Service Installed: {svc_name}",
                severity="HIGH",
                plain_english_evidence=(
                    f"A new system service '{svc_name}' was registered pointing to binary '{image_path}'. "
                    f"Services provide persistence and execute with elevated SYSTEM privileges (MITRE ATT&CK T1543.003)."
                ),
                status="OPEN",
                details=data,
            )
            anomalies.append(anomaly)

        # RULE-AUTH-01: >= 3 Failed Logins (Event 4625) within 5-minute sliding window
        elif event_id == 4625:
            five_mins_ago = now - timedelta(minutes=5)
            failed_count = (
                db.query(func.count(WindowsEventRecord.id))
                .filter(
                    WindowsEventRecord.endpoint_id == endpoint_id,
                    WindowsEventRecord.event_id == 4625,
                    WindowsEventRecord.time_generated >= five_mins_ago,
                )
                .scalar()
            ) or 0

            if failed_count >= 3:
                target_user = data.get("TargetUserName", "Unknown")
                logon_type = data.get("LogonType", "Unknown")
                ip = data.get("IpAddress", data.get("WorkstationName", "Unknown"))
                
                anomaly = AnomalyRecord(
                    endpoint_id=endpoint_id,
                    detection_type="RULE",
                    rule_id="RULE-AUTH-01",
                    title="Brute Force Authentication Attempt Detected",
                    severity="HIGH",
                    metric_name="failed_logons_5m",
                    observed_value=float(failed_count),
                    plain_english_evidence=(
                        f"Detected {failed_count} failed logon attempts within the last 5 minutes "
                        f"for user '{target_user}' (LogonType: {logon_type}, Source: {ip}). "
                        f"Violates brute-force threshold of >= 3 failures."
                    ),
                    status="OPEN",
                    details={
                        "failed_count": failed_count,
                        "target_user": target_user,
                        "logon_type": logon_type,
                        "source_ip": ip,
                        "event_record_id": event.record_id,
                    }
                )
                anomalies.append(anomaly)

        # RULE-AE-02: Account Lockout (Event 4740)
        elif event_id == 4740:
            target_user = data.get("TargetUserName", "Unknown")
            caller_comp = data.get("SubjectUserName", data.get("CallerComputerName", "Unknown"))
            anomaly = AnomalyRecord(
                endpoint_id=endpoint_id,
                detection_type="RULE",
                rule_id="RULE-AE-02",
                title=f"User Account Locked Out: {target_user}",
                severity="MEDIUM",
                plain_english_evidence=(
                    f"User account '{target_user}' was locked out following repeated authentication failures. "
                    f"Locked out on or from caller: '{caller_comp}'."
                ),
                status="OPEN",
                details=data
            )
            anomalies.append(anomaly)

        # RULE-AE-03: Privileged Group Modification (4728, 4732, 4756)
        elif event_id in (4728, 4732, 4756):
            group_name = data.get("TargetUserName", "").lower()
            member_name = data.get("MemberName", data.get("SubjectUserName", "Unknown"))
            privileged_groups = ["administrators", "domain admins", "enterprise admins", "backup operators", "remote desktop users"]
            
            is_priv = any(pg in group_name for pg in privileged_groups)
            anomaly = AnomalyRecord(
                endpoint_id=endpoint_id,
                detection_type="RULE",
                rule_id="RULE-AE-03",
                title=f"Privileged Group Membership Tampering: {data.get('TargetUserName', 'Admin Group')}",
                severity="CRITICAL" if is_priv else "HIGH",
                plain_english_evidence=(
                    f"Member '{member_name}' was added to privileged security group '{data.get('TargetUserName')}'. "
                    f"Subject administrator: '{data.get('SubjectUserName', 'SYSTEM')}'. Event ID: {event_id}."
                ),
                status="OPEN",
                details=data
            )
            anomalies.append(anomaly)

        # RULE-AE-04: Account Creation or Deletion (4720: Created, 4726: Deleted)
        elif event_id in (4720, 4726):
            action = "created" if event_id == 4720 else "deleted"
            target_user = data.get("TargetUserName", "Unknown")
            creator = data.get("SubjectUserName", "SYSTEM")
            anomaly = AnomalyRecord(
                endpoint_id=endpoint_id,
                detection_type="RULE",
                rule_id="RULE-AE-04",
                title=f"Local User Account {action.capitalize()}: {target_user}",
                severity="HIGH" if event_id == 4720 else "MEDIUM",
                plain_english_evidence=(
                    f"User account '{target_user}' was {action} by subject user '{creator}'. "
                    f"Account lifecycle events on production endpoints require administrative audit."
                ),
                status="OPEN",
                details=data
            )
            anomalies.append(anomaly)

        # RULE-AE-06: Critical Service Stopped or Crashed (7036 / 7034)
        elif event_id in (7036, 7034):
            service_name = data.get("param1", data.get("ServiceName", "Unknown Service"))
            status = data.get("param2", "stopped")
            if "stop" in status.lower() or event_id == 7034:
                critical_services = ["windefend", "mpssvc", "eventlog", "wuauserv", "spooler"]
                is_crit = any(cs in service_name.lower() for cs in critical_services)
                if is_crit:
                    anomaly = AnomalyRecord(
                        endpoint_id=endpoint_id,
                        detection_type="RULE",
                        rule_id="RULE-AE-06",
                        title=f"Critical Security Service Terminated: {service_name}",
                        severity="CRITICAL",
                        plain_english_evidence=(
                            f"Essential system security service '{service_name}' entered stopped/crashed state. "
                            f"Status: {status}. Event ID: {event_id}."
                        ),
                        status="OPEN",
                        details=data
                    )
                    anomalies.append(anomaly)

        # RULE-AE-07: Critical System Failures (Kernel Power 41, Unexpected Shutdown 6008)
        elif event_id in (41, 6008):
            anomaly = AnomalyRecord(
                endpoint_id=endpoint_id,
                detection_type="RULE",
                rule_id="RULE-AE-07",
                title="System Crash or Unclean Kernel Shutdown Detected",
                severity="HIGH",
                plain_english_evidence=(
                    f"Windows reported an abnormal shutdown or kernel power fault (Event ID {event_id}). "
                    f"Computer may have suffered kernel panic, power loss, or watchdog hardware reset."
                ),
                status="OPEN",
                details=data
            )
            anomalies.append(anomaly)

        # RULE-AE-08: Application Crashes & Hangs (1000, 1002, 1026)
        elif event_id in (1000, 1002, 1026):
            app_name = data.get("param1", data.get("FaultingApplicationName", "Application"))
            anomaly = AnomalyRecord(
                endpoint_id=endpoint_id,
                detection_type="RULE",
                rule_id="RULE-AE-08",
                title=f"Application Crash / Unhandled Exception: {app_name}",
                severity="MEDIUM",
                plain_english_evidence=(
                    f"Process '{app_name}' encountered an unhandled exception or hung (Event ID {event_id}). "
                    f"Faulting module: {data.get('param2', data.get('FaultingModuleName', 'N/A'))}."
                ),
                status="OPEN",
                details=data
            )
            anomalies.append(anomaly)

        return anomalies

    @staticmethod
    def evaluate_process_event(db: Session, proc: ProcessEventRecord) -> List[AnomalyRecord]:
        """Evaluates real-time process monitoring events against threat rules."""
        anomalies: List[AnomalyRecord] = []
        if proc.event_type != "STARTED":
            return anomalies

        cmd = proc.command_line or ""
        proc_name = proc.process_name or ""

        is_suspicious, rule_tag, reason, sev = RuleEngine._inspect_command_line(proc_name, cmd)
        if is_suspicious:
            anomaly = AnomalyRecord(
                endpoint_id=proc.endpoint_id,
                detection_type="RULE",
                rule_id=rule_tag,
                title=f"Suspicious Process Execution: {proc_name}",
                severity=sev,
                plain_english_evidence=(
                    f"Process '{proc_name}' (PID: {proc.pid}) executed suspicious command: '{cmd[:250]}'. "
                    f"Reason: {reason}. User: '{proc.username or 'SYSTEM'}'."
                ),
                status="OPEN",
                details={
                    "pid": proc.pid,
                    "ppid": proc.ppid,
                    "process_name": proc.process_name,
                    "executable_path": proc.executable_path,
                    "command_line": proc.command_line,
                    "username": proc.username,
                    "sha256": proc.sha256_hash,
                }
            )
            anomalies.append(anomaly)

        return anomalies

    @staticmethod
    def evaluate_network_event(db: Session, net: NetworkEventRecord) -> List[AnomalyRecord]:
        """Evaluates active socket connections against known C2 ports and reverse shells."""
        anomalies: List[AnomalyRecord] = []
        pname = (net.process_name or "").lower()
        rport = net.remote_port or 0
        raddr = net.remote_address or ""

        # Ignore local loopbacks and broadcast
        if raddr in ("127.0.0.1", "::1", "0.0.0.0", "localhost"):
            return anomalies

        # 1. Reverse Interactive Shell (cmd.exe or powershell.exe connecting out to non-local IP)
        if ("cmd.exe" in pname or "powershell" in pname) and rport not in (80, 443, 53):
            anomaly = AnomalyRecord(
                endpoint_id=net.endpoint_id,
                detection_type="RULE",
                rule_id="RULE-NET-REVSHELL",
                title=f"CRITICAL: Reverse Interactive Shell Detected ({pname})",
                severity="CRITICAL",
                plain_english_evidence=(
                    f"Interactive command shell '{pname}' (PID: {net.pid}) established an outbound network connection "
                    f"to remote socket {raddr}:{rport}. Strongly indicates active reverse shell or remote access payload."
                ),
                status="OPEN",
                details={
                    "pid": net.pid,
                    "process_name": net.process_name,
                    "remote_address": raddr,
                    "remote_port": rport,
                    "protocol": net.protocol,
                }
            )
            anomalies.append(anomaly)

        # 2. Known Hacker / Metasploit C2 Ports
        suspicious_c2_ports = {
            4444: "Metasploit default multi-handler C2 port",
            1337: "Classic hacker backdoor port",
            5555: "Suspicious remote Trojan / ADB control port",
            6667: "IRC Botnet command and control port",
        }
        if rport in suspicious_c2_ports:
            desc = suspicious_c2_ports[rport]
            anomaly = AnomalyRecord(
                endpoint_id=net.endpoint_id,
                detection_type="RULE",
                rule_id="RULE-NET-C2PORT",
                title=f"Suspicious Outbound C2 Port Connection ({rport})",
                severity="HIGH",
                plain_english_evidence=(
                    f"Process '{pname}' connected to known adversary C2 port {rport} ({desc}) at {raddr}. "
                    f"Violates baseline network egress policy."
                ),
                status="OPEN",
                details={
                    "pid": net.pid,
                    "process_name": net.process_name,
                    "remote_address": raddr,
                    "remote_port": rport,
                    "protocol": net.protocol,
                }
            )
            anomalies.append(anomaly)

        return anomalies

    @staticmethod
    def evaluate_fim_event(fim_event) -> Optional[AnomalyRecord]:
        """RULE-AE-05: FIM violation (modified or deleted critical file)."""
        if fim_event.change_type in ("MODIFIED", "DELETED"):
            return AnomalyRecord(
                endpoint_id=fim_event.endpoint_id,
                detection_type="RULE",
                rule_id="RULE-AE-05",
                title=f"Critical File Integrity Violation: {fim_event.file_path}",
                severity="HIGH" if fim_event.change_type == "MODIFIED" else "CRITICAL",
                plain_english_evidence=(
                    f"Monitored protected file '{fim_event.file_path}' was {fim_event.change_type.lower()}. "
                    f"Current SHA-256: {fim_event.sha256_hash or 'None'}. "
                    f"Baseline SHA-256: {fim_event.baseline_sha256_hash or 'None'}."
                ),
                status="OPEN",
                details={
                    "file_path": fim_event.file_path,
                    "change_type": fim_event.change_type,
                    "sha256": fim_event.sha256_hash,
                    "baseline_sha256": fim_event.baseline_sha256_hash,
                    "diff": fim_event.unified_diff,
                }
            )
        return None

    @staticmethod
    def evaluate_behavioral_telemetry(telemetry) -> Optional[AnomalyRecord]:
        """BEHAVIORAL-01: Cadence deviation across mouse and keyboard activity metrics."""
        if telemetry.mouse_cadence > 25.0 and telemetry.keyboard_cadence == 0.0:
            return AnomalyRecord(
                endpoint_id=telemetry.endpoint_id,
                detection_type="RULE",
                rule_id="BEHAVIORAL-01",
                title="Abnormal Input Cadence: Rapid Mouse Movement Without Typing",
                severity="MEDIUM",
                metric_name="mouse_cadence",
                observed_value=telemetry.mouse_cadence,
                plain_english_evidence=(
                    f"Observed mouse activity cadence of {telemetry.mouse_cadence:.1f} events/sec with zero "
                    f"keyboard input. Potential automated UI navigation or mouse jiggler software."
                ),
                status="OPEN",
                details={
                    "mouse_cadence": telemetry.mouse_cadence,
                    "keyboard_cadence": telemetry.keyboard_cadence,
                }
            )
        return None
