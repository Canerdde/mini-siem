"""
Notification Service for Mini SIEM
Handles Email, Slack, and Webhook notifications
"""
import requests
import smtplib
import logging
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from typing import Optional
from app.config import settings
from app.models import Alert, AlertSeverity

logger = logging.getLogger(__name__)


def send_email_notification(alert: Alert) -> bool:
    """
    Send email notification for critical/high severity alerts
    
    Args:
        alert: Alert object to notify about
        
    Returns:
        True if sent successfully, False otherwise
    """
    try:
        # Check if email is configured
        if not hasattr(settings, 'SMTP_HOST') or not settings.SMTP_HOST:
            logger.debug("Email not configured, skipping email notification")
            return False
        
        # Only send for high/critical severity
        if alert.severity not in [AlertSeverity.HIGH, AlertSeverity.CRITICAL]:
            return False
        
        # Prepare email content
        subject = f"[SIEM] {alert.severity.value.upper()} Alert: {alert.threat_type.value if alert.threat_type else 'Unknown'}"
        
        html_message = f"""
        <html>
        <head>
            <style>
                body {{ font-family: Arial, sans-serif; }}
                .alert-box {{ 
                    border-left: 4px solid {'#FF4444' if alert.severity == AlertSeverity.CRITICAL else '#FF8800'};
                    padding: 15px;
                    background-color: #f5f5f5;
                    margin: 10px 0;
                }}
                .severity {{ font-weight: bold; color: {'#FF4444' if alert.severity == AlertSeverity.CRITICAL else '#FF8800'}; }}
                .detail {{ margin: 5px 0; }}
            </style>
        </head>
        <body>
            <h2>🚨 Security Alert</h2>
            <div class="alert-box">
                <div class="detail"><strong>Threat Type:</strong> {alert.threat_type.value if alert.threat_type else 'Unknown'}</div>
                <div class="detail"><strong>Severity:</strong> <span class="severity">{alert.severity.value.upper()}</span></div>
                <div class="detail"><strong>Title:</strong> {alert.title}</div>
                <div class="detail"><strong>Description:</strong> {alert.description}</div>
                <div class="detail"><strong>Source IP:</strong> {alert.source_ip or 'N/A'}</div>
                <div class="detail"><strong>Affected User:</strong> {alert.affected_user or 'N/A'}</div>
                <div class="detail"><strong>Timestamp:</strong> {alert.timestamp.strftime('%Y-%m-%d %H:%M:%S') if alert.timestamp else 'N/A'}</div>
            </div>
            <p><small>This is an automated message from Mini SIEM System</small></p>
        </body>
        </html>
        """
        
        # Create message
        msg = MIMEMultipart("alternative")
        msg["From"] = getattr(settings, 'EMAIL_FROM', 'siem@system.com')
        msg["To"] = getattr(settings, 'EMAIL_TO', 'security@company.com')
        msg["Subject"] = subject
        
        # Add HTML content
        msg.attach(MIMEText(html_message, "html"))
        
        # Send email
        smtp_host = getattr(settings, 'SMTP_HOST', 'smtp.gmail.com')
        smtp_port = getattr(settings, 'SMTP_PORT', 587)
        smtp_user = getattr(settings, 'SMTP_USER', '')
        smtp_password = getattr(settings, 'SMTP_PASSWORD', '')
        
        if not smtp_user or not smtp_password:
            logger.warning("SMTP credentials not configured, skipping email notification")
            return False
        
        with smtplib.SMTP(smtp_host, smtp_port) as server:
            server.starttls()
            server.login(smtp_user, smtp_password)
            server.send_message(msg)
        
        logger.info(f"Email notification sent for alert {alert.id}")
        return True
        
    except Exception as e:
        logger.error(f"Error sending email notification: {e}")
        return False


def send_slack_notification(alert: Alert) -> bool:
    """
    Send Slack notification for critical/high severity alerts
    
    Args:
        alert: Alert object to notify about
        
    Returns:
        True if sent successfully, False otherwise
    """
    try:
        # Check if Slack webhook is configured
        slack_webhook = getattr(settings, 'SLACK_WEBHOOK_URL', None)
        if not slack_webhook:
            logger.debug("Slack webhook not configured, skipping Slack notification")
            return False
        
        # Only send for high/critical severity
        if alert.severity not in [AlertSeverity.HIGH, AlertSeverity.CRITICAL]:
            return False
        
        # Determine emoji based on severity
        emoji = "🔥" if alert.severity == AlertSeverity.CRITICAL else "⚠️"
        
        # Prepare Slack message
        message = f"""
{emoji} *SECURITY ALERT*

*Type:* {alert.threat_type.value.replace('_', ' ').title() if alert.threat_type else 'Unknown'}
*Severity:* {alert.severity.value.upper()}
*Title:* {alert.title}
*Description:* {alert.description}
*Source IP:* {alert.source_ip or 'N/A'}
*Affected User:* {alert.affected_user or 'N/A'}
*Timestamp:* {alert.timestamp.strftime('%Y-%m-%d %H:%M:%S') if alert.timestamp else 'N/A'}

<http://localhost:3000/alerts|View Alert in Dashboard>
"""
        
        payload = {
            "text": message,
            "username": "Mini SIEM",
            "icon_emoji": ":shield:"
        }
        
        response = requests.post(slack_webhook, json=payload, timeout=5)
        response.raise_for_status()
        
        logger.info(f"Slack notification sent for alert {alert.id}")
        return True
        
    except requests.exceptions.RequestException as e:
        logger.error(f"Error sending Slack notification: {e}")
        return False
    except Exception as e:
        logger.error(f"Unexpected error sending Slack notification: {e}")
        return False


def send_webhook_notification(alert: Alert, webhook_url: Optional[str] = None) -> bool:
    """
    Send webhook notification for all alerts (configurable)
    
    Args:
        alert: Alert object to notify about
        webhook_url: Optional webhook URL (if not provided, uses settings.WEBHOOK_URL)
        
    Returns:
        True if sent successfully, False otherwise
    """
    try:
        # Use provided webhook_url or fall back to settings
        if not webhook_url:
            webhook_url = getattr(settings, 'WEBHOOK_URL', None)
        
        if not webhook_url:
            logger.debug("Webhook URL not configured, skipping webhook notification")
            return False
        
        # Prepare webhook payload
        payload = {
            "event": "ALERT_CREATED",
            "alert": {
                "id": alert.id,
                "threat_type": alert.threat_type.value if alert.threat_type else None,
                "severity": alert.severity.value if alert.severity else None,
                "status": alert.status.value if alert.status else None,
                "title": alert.title,
                "description": alert.description,
                "source_ip": alert.source_ip,
                "destination_ip": alert.destination_ip,
                "affected_user": alert.affected_user,
                "timestamp": alert.timestamp.isoformat() if alert.timestamp else None,
                "created_at": alert.created_at.isoformat() if alert.created_at else None,
            }
        }
        
        response = requests.post(webhook_url, json=payload, timeout=10)
        response.raise_for_status()
        
        logger.info(f"Webhook notification sent for alert {alert.id}")
        return True
        
    except requests.exceptions.RequestException as e:
        logger.error(f"Error sending webhook notification: {e}")
        return False
    except Exception as e:
        logger.error(f"Unexpected error sending webhook notification: {e}")
        return False


def notify_alert(alert: Alert) -> dict:
    """
    Send all configured notifications for an alert
    
    Args:
        alert: Alert object to notify about
        
    Returns:
        Dictionary with notification results
    """
    results = {
        "email": False,
        "slack": False,
        "webhook": False
    }
    
    # Send notifications (non-blocking, errors are logged but don't fail)
    try:
        results["email"] = send_email_notification(alert)
    except Exception as e:
        logger.error(f"Email notification failed: {e}")
    
    try:
        results["slack"] = send_slack_notification(alert)
    except Exception as e:
        logger.error(f"Slack notification failed: {e}")
    
    try:
        results["webhook"] = send_webhook_notification(alert)
    except Exception as e:
        logger.error(f"Webhook notification failed: {e}")
    
    return results

