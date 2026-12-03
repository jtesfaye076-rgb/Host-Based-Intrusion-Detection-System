"""
Asynchronous Ingestion Background Worker.
Drains items from event_queue, persists them in the DB, triggers rule and statistical engines,
evaluates multi-signal correlation, enqueues response actions, and broadcasts to WebSockets.
"""
import asyncio
from datetime import datetime, timezone
from typing import Dict, Any

from backend.app.database import SessionLocal
from backend.app.engine.queue import event_queue
from backend.app.engine.rules import RuleEngine
from backend.app.engine.statistical import StatisticalEngine
from backend.app.engine.correlation import CorrelationEngine
from backend.app.engine.threat_intel import ThreatIntelEngine
from backend.app.engine.response_matrix import ResponseMatrix
from backend.app.api.ws import ws_manager
from backend.app.models import (
    Endpoint, TelemetryRecord, WindowsEventRecord, FIMRecord,
    ProcessEventRecord, NetworkEventRecord, RegistryEventRecord, USBEventRecord,
    CommonSecurityEvent, InstalledSoftware, AnomalyRecord
)

async def start_ingestion_worker():
    """Background async task running for the lifetime of the application."""
    print("[*] Ingestion background worker started.")
    while True:
        try:
            item = await event_queue.get()
            event_type = item.get("type")
            payload = item.get("payload", {})

            # Process event in a DB session
            await process_event(event_type, payload)

            event_queue.task_done()
        except asyncio.CancelledError:
            break
        except Exception as e:
            print(f"[!] Error in ingestion worker: {e}")
            await asyncio.sleep(0.1)

async def process_event(event_type: str, payload: Dict[str, Any]):
    with SessionLocal() as db:
        endpoint_id = payload.get("endpoint_id")
        if not endpoint_id:
            return

        anomalies_to_record = []

        if event_type == "telemetry":
            record = TelemetryRecord(
                endpoint_id=endpoint_id,
                cpu_percent=payload.get("cpu_percent", 0.0),
                ram_percent=payload.get("ram_percent", 0.0),
                ram_used_bytes=payload.get("ram_used_bytes", 0),
                ram_total_bytes=payload.get("ram_total_bytes", 0),
                disk_percent=payload.get("disk_percent", 0.0),
                disk_used_bytes=payload.get("disk_used_bytes", 0),
                disk_total_bytes=payload.get("disk_total_bytes", 0),
                process_count=payload.get("process_count", 0),
                network_socket_count=payload.get("network_socket_count", 0),
                io_read_bytes_per_sec=payload.get("io_read_bytes_per_sec", 0),
                io_write_bytes_per_sec=payload.get("io_write_bytes_per_sec", 0),
                uptime_seconds=payload.get("uptime_seconds", 0),
                logged_in_user=payload.get("logged_in_user"),
                firewall_enabled=payload.get("firewall_enabled", False),
                defender_enabled=payload.get("defender_enabled", False),
                mouse_cadence=payload.get("mouse_cadence_events_per_sec", 0.0),
                keyboard_cadence=payload.get("keyboard_cadence_events_per_sec", 0.0),
                cadence_ratio=payload.get("cadence_ratio", 0.0),
            )
            db.add(record)
            db.commit()

            # Update endpoint last_heartbeat & posture
            ep = db.query(Endpoint).filter_by(id=endpoint_id).first()
            if ep:
                ep.last_heartbeat = datetime.now(timezone.utc)
                ep.status = "ONLINE"
                ep.firewall_enabled = record.firewall_enabled
                ep.defender_enabled = record.defender_enabled
                ep.uptime_seconds = record.uptime_seconds
                if record.logged_in_user:
                    ep.active_user = record.logged_in_user
                db.commit()

            # Statistical Anomaly Evaluation (Z-Score with mathematical guards)
            stat_anomalies = StatisticalEngine.evaluate_telemetry(db, record)
            anomalies_to_record.extend(stat_anomalies)

            # Behavioral Cadence Evaluation
            beh_anomaly = RuleEngine.evaluate_behavioral_telemetry(record)
            if beh_anomaly:
                anomalies_to_record.append(beh_anomaly)

            # Broadcast live telemetry update to UI
            await ws_manager.broadcast("telemetry_update", {
                "endpoint_id": endpoint_id,
                "cpu_percent": record.cpu_percent,
                "ram_percent": record.ram_percent,
                "disk_percent": record.disk_percent,
                "process_count": record.process_count,
                "socket_count": record.network_socket_count,
                "timestamp": record.timestamp.isoformat(),
            })

        elif event_type == "windows_event":
            time_gen = datetime.fromtimestamp(payload.get("time_generated", 0) / 1000.0, tz=timezone.utc) if payload.get("time_generated") else datetime.now(timezone.utc)
            record = WindowsEventRecord(
                endpoint_id=endpoint_id,
                channel=payload.get("channel", "Security"),
                event_id=payload.get("event_id", 0),
                record_id=payload.get("record_id", 0),
                provider_name=payload.get("provider_name", ""),
                computer_name=payload.get("computer_name", ""),
                time_generated=time_gen,
                level=str(payload.get("level", "Information")),
                task_category=payload.get("task_category"),
                message=payload.get("message"),
                event_data=payload.get("event_data", {}),
                raw_xml=payload.get("raw_xml"),
            )
            db.add(record)
            db.commit()

            # Evaluate Rule-Based Engine
            rule_anomalies = RuleEngine.evaluate_windows_event(db, record)
            anomalies_to_record.extend(rule_anomalies)

            await ws_manager.broadcast("windows_event", {
                "endpoint_id": endpoint_id,
                "event_id": record.event_id,
                "channel": record.channel,
                "level": record.level,
                "message": (record.message or "")[:150],
                "timestamp": record.time_generated.isoformat(),
            })

        elif event_type == "fim_event":
            record = FIMRecord(
                endpoint_id=endpoint_id,
                file_path=payload.get("file_path", ""),
                change_type=payload.get("change_type", "MODIFIED"),
                sha256_hash=payload.get("sha256_hash", ""),
                previous_sha256_hash=payload.get("previous_sha256_hash"),
                baseline_sha256_hash=payload.get("baseline_sha256_hash"),
                unified_diff=payload.get("unified_diff"),
                file_size_bytes=payload.get("file_size_bytes", 0),
                is_quarantined=payload.get("is_quarantined", False),
                quarantine_path=payload.get("quarantine_path"),
                is_restored=payload.get("is_restored", False),
            )
            db.add(record)
            db.commit()

            fim_anomaly = RuleEngine.evaluate_fim_event(record)
            if fim_anomaly:
                anomalies_to_record.append(fim_anomaly)

            # Check Threat Intelligence Hash database for FIM files
            if record.sha256_hash:
                threat = ThreatIntelEngine.check_hash(db, record.sha256_hash)
                if threat:
                    ti_anomaly = AnomalyRecord(
                        endpoint_id=endpoint_id,
                        detection_type="THREAT_INTEL",
                        rule_id="RULE-THREAT-INTEL-MATCH",
                        title=f"Malware Signature Match: {threat.malware_name}",
                        severity=threat.severity or "CRITICAL",
                        plain_english_evidence=(
                            f"File '{record.file_path}' matches known malicious SHA-256 signature "
                            f"'{record.sha256_hash}' ({threat.malware_name}, Source: {threat.source})."
                        ),
                        status="OPEN",
                        details={"file_path": record.file_path, "sha256": record.sha256_hash, "malware_name": threat.malware_name}
                    )
                    anomalies_to_record.append(ti_anomaly)

            await ws_manager.broadcast("fim_event", {
                "endpoint_id": endpoint_id,
                "file_path": record.file_path,
                "change_type": record.change_type,
                "sha256": record.sha256_hash,
                "timestamp": record.timestamp.isoformat(),
            })

        elif event_type == "process_event":
            record = ProcessEventRecord(
                endpoint_id=endpoint_id,
                event_type=payload.get("event_type", "STARTED"),
                pid=payload.get("pid", 0),
                ppid=payload.get("ppid"),
                process_name=payload.get("process_name", ""),
                executable_path=payload.get("executable_path"),
                command_line=payload.get("command_line"),
                username=payload.get("username"),
                sha256_hash=payload.get("sha256_hash"),
                parent_process_name=payload.get("parent_process_name"),
            )
            db.add(record)
            db.commit()

            proc_anomalies = RuleEngine.evaluate_process_event(db, record)
            anomalies_to_record.extend(proc_anomalies)

            # Check Threat Intelligence Hash database for executing binaries
            if record.sha256_hash:
                threat = ThreatIntelEngine.check_hash(db, record.sha256_hash)
                if threat:
                    ti_anomaly = AnomalyRecord(
                        endpoint_id=endpoint_id,
                        detection_type="THREAT_INTEL",
                        rule_id="RULE-THREAT-INTEL-MATCH",
                        title=f"Malicious Binary Execution: {threat.malware_name}",
                        severity=threat.severity or "CRITICAL",
                        plain_english_evidence=(
                            f"Process '{record.process_name}' (PID: {record.pid}) matches known malware hash "
                            f"'{record.sha256_hash}' ({threat.malware_name}, Source: {threat.source})."
                        ),
                        status="OPEN",
                        details={"process_name": record.process_name, "pid": record.pid, "sha256": record.sha256_hash, "malware_name": threat.malware_name}
                    )
                    anomalies_to_record.append(ti_anomaly)

            await ws_manager.broadcast("process_event", {
                "endpoint_id": endpoint_id,
                "pid": record.pid,
                "name": record.process_name,
                "action": record.event_type,
            })

        elif event_type == "network_event":
            record = NetworkEventRecord(
                endpoint_id=endpoint_id,
                protocol=payload.get("protocol", "TCP"),
                local_address=payload.get("local_address", ""),
                local_port=payload.get("local_port", 0),
                remote_address=payload.get("remote_address", ""),
                remote_port=payload.get("remote_port", 0),
                pid=payload.get("pid", 0),
                process_name=payload.get("process_name"),
                connection_state=payload.get("connection_state"),
            )
            db.add(record)
            db.commit()

            net_anomalies = RuleEngine.evaluate_network_event(db, record)
            anomalies_to_record.extend(net_anomalies)

        elif event_type == "registry_event":
            record = RegistryEventRecord(
                endpoint_id=endpoint_id,
                hive=payload.get("hive", "HKLM"),
                key_path=payload.get("key_path", ""),
                value_name=payload.get("value_name"),
                value_data=payload.get("value_data"),
                change_type=payload.get("change_type", "SET_VALUE"),
            )
            db.add(record)
            db.commit()

            await ws_manager.broadcast("registry_event", {
                "endpoint_id": endpoint_id,
                "key": record.key_path,
                "value_name": record.value_name,
            })

        elif event_type == "usb_event":
            record = USBEventRecord(
                endpoint_id=endpoint_id,
                action=payload.get("action", "INSERTED"),
                device_id=payload.get("device_id", ""),
                description=payload.get("description"),
                serial_number=payload.get("serial_number"),
                vendor_id=payload.get("vendor_id"),
                product_id=payload.get("product_id"),
            )
            db.add(record)
            db.commit()

            await ws_manager.broadcast("usb_event", {
                "endpoint_id": endpoint_id,
                "action": record.action,
                "description": record.description,
            })

        elif event_type == "common_event":
            time_gen = datetime.now(timezone.utc)
            if payload.get("timestamp"):
                try:
                    time_gen = datetime.fromisoformat(payload["timestamp"])
                except Exception:
                    pass

            record = CommonSecurityEvent(
                endpoint_id=endpoint_id,
                hostname=payload.get("hostname", "Unknown"),
                collector=payload.get("collector", "GENERIC"),
                source=payload.get("source", "System"),
                category=payload.get("category", "SYSTEM"),
                event_type=payload.get("event_type", "UNKNOWN"),
                severity=payload.get("severity", "INFORMATIONAL"),
                event_timestamp=time_gen,
                ingest_timestamp=datetime.now(timezone.utc),
                file_path=payload.get("file_path"),
                process_name=payload.get("process_name"),
                pid=payload.get("pid"),
                username=payload.get("username"),
                source_ip=payload.get("source_ip"),
                destination_ip=payload.get("destination_ip"),
                sha256_hash=payload.get("sha256_hash"),
                data=payload.get("data", {}),
                collection_status=payload.get("collection_status", "SUCCESS"),
                error_message=payload.get("error_message"),
            )
            db.add(record)
            db.commit()

            await ws_manager.broadcast("common_security_event", {
                "id": record.id,
                "endpoint_id": endpoint_id,
                "collector": record.collector,
                "category": record.category,
                "event_type": record.event_type,
                "severity": record.severity,
                "timestamp": record.event_timestamp.isoformat(),
            })

        elif event_type == "software_inventory":
            items = payload.get("software", [])
            now = datetime.now(timezone.utc)
            existing = {
                sw.name: sw for sw in db.query(InstalledSoftware).filter_by(endpoint_id=endpoint_id).all()
            }
            current_names = set()
            for s in items:
                name = s.get("name")
                if not name:
                    continue
                current_names.add(name)
                if name in existing:
                    sw = existing[name]
                    sw.version = s.get("version", sw.version)
                    sw.vendor = s.get("vendor", sw.vendor)
                    sw.install_date = s.get("install_date", sw.install_date)
                    sw.install_location = s.get("install_location", sw.install_location)
                    sw.architecture = s.get("architecture", sw.architecture)
                    sw.last_detected = now
                    sw.is_active = True
                else:
                    new_sw = InstalledSoftware(
                        endpoint_id=endpoint_id,
                        name=name,
                        version=s.get("version", ""),
                        vendor=s.get("vendor"),
                        install_date=s.get("install_date"),
                        install_location=s.get("install_location"),
                        architecture=s.get("architecture", "x64"),
                        first_detected=now,
                        last_detected=now,
                        is_active=True,
                    )
                    db.add(new_sw)

            # Mark missing as inactive
            for name, sw in existing.items():
                if name not in current_names:
                    sw.is_active = False

            db.commit()

            await ws_manager.broadcast("software_inventory_update", {
                "endpoint_id": endpoint_id,
                "total_apps": len(current_names),
                "timestamp": now.isoformat(),
            })

        # Process any newly detected anomalies
        for anomaly in anomalies_to_record:
            db.add(anomaly)
            db.commit()

            # Enqueue response in Response Center
            action = ResponseMatrix.handle_anomaly(db, anomaly)

            # Broadcast anomaly alert to SOC
            await ws_manager.broadcast("anomaly_alert", {
                "id": anomaly.id,
                "endpoint_id": anomaly.endpoint_id,
                "rule_id": anomaly.rule_id,
                "title": anomaly.title,
                "severity": anomaly.severity,
                "z_score": anomaly.z_score,
                "baseline_mean": anomaly.baseline_mean,
                "evidence": anomaly.plain_english_evidence,
                "action_id": action.id if action else None,
                "suggested_action": action.action_type if action else None,
                "timestamp": anomaly.timestamp.isoformat(),
            })

        # Run Multi-Signal Temporal Correlation if any anomalies exist
        if anomalies_to_record:
            incident = CorrelationEngine.evaluate_correlations(db, endpoint_id)
            if incident:
                await ws_manager.broadcast("incident_alert", {
                    "incident_id": incident.incident_uuid,
                    "endpoint_id": endpoint_id,
                    "title": incident.title,
                    "severity": incident.severity,
                    "signals_count": len(incident.signals),
                })
