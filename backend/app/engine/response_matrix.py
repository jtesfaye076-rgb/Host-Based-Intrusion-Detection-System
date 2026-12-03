"""
Incident Response Matrix and Response Center Engine.
Maps alert severity to automated / suggested mitigation actions:
  - LOW -> GUI Popup on target desktop
  - MEDIUM -> Audible Beep on target PC + SMTP HTML email to security admins
  - HIGH / CRITICAL -> Audible Beep + Remote Workstation Lock
Places actions in the 'Awaiting Decision' queue or auto-dispatches based on policy.
"""
import smtplib
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from datetime import datetime, timezone
from typing import Optional, Dict, Any
from sqlalchemy.orm import Session

from backend.app.config import settings
from backend.app.models.anomaly import AnomalyRecord
from backend.app.models.response import IncidentResponseAction, RemoteCommand

class ResponseMatrix:
    @staticmethod
    def handle_anomaly(db: Session, anomaly: AnomalyRecord) -> Optional[IncidentResponseAction]:
        """Maps anomaly severity to containment actions and enqueues into Response Center."""
        sev = anomaly.severity.upper()
        action_type = "POPUP_MESSAGE"
        action_payload: Dict[str, Any] = {}

        if sev == "LOW":
            action_type = "POPUP_MESSAGE"
            action_payload = {
                "title": f"Security Notice: {anomaly.rule_id}",
                "message": f"Anomaly detected on your workstation: {anomaly.title}",
            }
        elif sev == "MEDIUM":
            action_type = "AUDIBLE_BEEP"
            action_payload = {"frequency_hz": "1200", "duration_ms": "1000"}
            # Send SMTP email notification
            ResponseMatrix.send_smtp_alert(
                subject=f"[EDR ALERT - MEDIUM] {anomaly.title} on {anomaly.endpoint_id}",
                body=f"<h3>SOC Security Notification</h3><p>{anomaly.plain_english_evidence}</p>"
            )
        elif sev in ("HIGH", "CRITICAL"):
            action_type = "LOCK_WORKSTATION"
            action_payload = {
                "reason": f"High severity violation: {anomaly.rule_id}",
                "duration_seconds": 600,
            }
            # Also notify admins
            ResponseMatrix.send_smtp_alert(
                subject=f"[EDR CRITICAL] Containment Triggered for {anomaly.endpoint_id}",
                body=f"<h3>Critical Security Alert</h3><p>{anomaly.plain_english_evidence}</p>"
            )

        # Record action in Response Center
        action = IncidentResponseAction(
            anomaly_id=anomaly.id,
            endpoint_id=anomaly.endpoint_id,
            action_type=action_type,
            action_payload=action_payload,
            severity=sev,
            status="AWAITING_DECISION",  # Allows SOC admin to approve, modify, or override
            suggested_at=datetime.now(timezone.utc),
            execution_result="Pending analyst review in SOC Response Center",
        )
        db.add(action)
        db.commit()
        return action

    @staticmethod
    def send_smtp_alert(subject: str, body: str):
        """Sends an HTML alert email to security admins if SMTP is enabled."""
        if not settings.SMTP_ENABLED or not settings.SMTP_ADMIN_RECIPIENTS:
            return

        try:
            msg = MIMEMultipart("alternative")
            msg["Subject"] = subject
            msg["From"] = settings.SMTP_FROM_EMAIL
            msg["To"] = ", ".join(settings.SMTP_ADMIN_RECIPIENTS)

            html_part = MIMEText(body, "html")
            msg.attach(html_part)

            server = smtplib.SMTP(settings.SMTP_HOST, settings.SMTP_PORT, timeout=5)
            server.starttls()
            if settings.SMTP_USERNAME and settings.SMTP_PASSWORD:
                server.login(settings.SMTP_USERNAME, settings.SMTP_PASSWORD)
            server.sendmail(settings.SMTP_FROM_EMAIL, settings.SMTP_ADMIN_RECIPIENTS, msg.as_string())
            server.quit()
        except Exception as e:
            print(f"[!] SMTP alert delivery error: {e}")
