"""
SOAR (Security Orchestration & Automation) Engine
Executes automated playbooks when alerts are triggered
"""
import logging
import json
from typing import Optional
from sqlalchemy.orm import Session
from datetime import datetime
from app.models import Playbook, Alert, ThreatType, AlertSeverity
from app.notifications import send_email_notification, send_slack_notification, send_webhook_notification

logger = logging.getLogger(__name__)


def block_ip(ip: str) -> bool:
    """
    Simulate IP blocking (in production, this would integrate with firewall/network devices)
    
    Args:
        ip: IP address to block
        
    Returns:
        True if successful, False otherwise
    """
    try:
        # In production, this would:
        # - Call firewall API (e.g., pfSense, Fortinet, etc.)
        # - Update network ACLs
        # - Add to blocklist database
        logger.info(f"[SOAR] Blocking IP: {ip}")
        print(f"[SOAR] Blocking IP: {ip}")
        # TODO: Implement actual firewall integration
        return True
    except Exception as e:
        logger.error(f"[SOAR] Error blocking IP {ip}: {e}")
        return False


def auto_resolve_alert(db: Session, alert: Alert) -> bool:
    """
    Automatically resolve an alert (mark as resolved)
    
    Args:
        db: Database session
        alert: Alert to resolve
        
    Returns:
        True if successful, False otherwise
    """
    try:
        from app.models import AlertStatus
        alert.status = AlertStatus.RESOLVED
        alert.resolved_at = datetime.utcnow()
        alert.resolved_by = "SOAR_AUTOMATION"
        db.commit()
        logger.info(f"[SOAR] Auto-resolved alert {alert.id}")
        return True
    except Exception as e:
        logger.error(f"[SOAR] Error auto-resolving alert {alert.id}: {e}")
        db.rollback()
        return False


def isolate_resource(resource: str, resource_type: str = "ip") -> bool:
    """
    Simulate resource isolation (in production, this would isolate VMs, containers, etc.)
    
    Args:
        resource: Resource identifier (IP, hostname, etc.)
        resource_type: Type of resource (ip, hostname, user, etc.)
        
    Returns:
        True if successful, False otherwise
    """
    try:
        logger.info(f"[SOAR] Isolating {resource_type}: {resource}")
        print(f"[SOAR] Isolating {resource_type}: {resource}")
        # TODO: Implement actual isolation (e.g., disable user account, quarantine VM, etc.)
        return True
    except Exception as e:
        logger.error(f"[SOAR] Error isolating {resource_type} {resource}: {e}")
        return False


def execute_playbook(db: Session, alert: Alert) -> dict:
    """
    Execute all matching playbooks for a given alert
    
    Args:
        db: Database session
        alert: Alert that triggered the playbook
        
    Returns:
        Dictionary with execution results
    """
    results = {
        "executed": [],
        "failed": [],
        "skipped": []
    }
    
    try:
        # Find matching playbooks
        query = db.query(Playbook).filter(
            Playbook.enabled == True,
            Playbook.trigger == alert.threat_type.value
        )
        
        # Optional severity filter
        if alert.severity:
            # Match playbooks with matching severity OR no severity filter (null)
            query = query.filter(
                (Playbook.severity == alert.severity.value) | (Playbook.severity.is_(None))
            )
        
        playbooks = query.all()
        
        if not playbooks:
            logger.debug(f"[SOAR] No matching playbooks for alert {alert.id} (type: {alert.threat_type.value}, severity: {alert.severity.value})")
            return results
        
        logger.info(f"[SOAR] Found {len(playbooks)} matching playbook(s) for alert {alert.id}")
        
        for playbook in playbooks:
            try:
                logger.info(f"[SOAR] Executing playbook: {playbook.name} (action: {playbook.action})")
                
                success = False
                action_config = None
                
                # Parse action config if present
                if playbook.action_config:
                    try:
                        action_config = json.loads(playbook.action_config)
                    except json.JSONDecodeError:
                        logger.warning(f"[SOAR] Invalid JSON in action_config for playbook {playbook.id}")
                
                # Execute action based on type
                if playbook.action == "block_ip":
                    if alert.source_ip:
                        success = block_ip(alert.source_ip)
                    else:
                        logger.warning(f"[SOAR] Cannot block IP: alert {alert.id} has no source_ip")
                        results["skipped"].append({
                            "playbook": playbook.name,
                            "reason": "No source IP in alert"
                        })
                        continue
                
                elif playbook.action == "send_email":
                    success = send_email_notification(alert)
                
                elif playbook.action == "send_slack":
                    success = send_slack_notification(alert)
                
                elif playbook.action == "webhook":
                    if action_config and "url" in action_config:
                        webhook_url = action_config["url"]
                        success = send_webhook_notification(alert, webhook_url)
                    else:
                        logger.warning(f"[SOAR] Webhook playbook {playbook.id} missing URL in action_config")
                        results["skipped"].append({
                            "playbook": playbook.name,
                            "reason": "Missing webhook URL in config"
                        })
                        continue
                
                elif playbook.action == "auto_resolve":
                    success = auto_resolve_alert(db, alert)
                
                elif playbook.action == "isolate":
                    if alert.source_ip:
                        success = isolate_resource(alert.source_ip, "ip")
                    elif alert.affected_user:
                        success = isolate_resource(alert.affected_user, "user")
                    else:
                        logger.warning(f"[SOAR] Cannot isolate: alert {alert.id} has no source_ip or affected_user")
                        results["skipped"].append({
                            "playbook": playbook.name,
                            "reason": "No resource to isolate"
                        })
                        continue
                
                else:
                    logger.warning(f"[SOAR] Unknown action type: {playbook.action}")
                    results["skipped"].append({
                        "playbook": playbook.name,
                        "reason": f"Unknown action: {playbook.action}"
                    })
                    continue
                
                # Update playbook execution stats
                if success:
                    # Handle None execution_count
                    if playbook.execution_count is None:
                        playbook.execution_count = 0
                    old_count = playbook.execution_count
                    playbook.execution_count += 1
                    playbook.last_executed = datetime.utcnow()
                    db.commit()
                    db.refresh(playbook)  # Refresh to get updated values
                    logger.info(f"[SOAR] Successfully executed playbook: {playbook.name} (execution_count: {old_count} -> {playbook.execution_count})")
                    results["executed"].append({
                        "playbook": playbook.name,
                        "action": playbook.action,
                        "alert_id": alert.id
                    })
                else:
                    results["failed"].append({
                        "playbook": playbook.name,
                        "action": playbook.action,
                        "alert_id": alert.id
                    })
                    logger.error(f"[SOAR] Failed to execute playbook: {playbook.name}")
            
            except Exception as e:
                logger.error(f"[SOAR] Error executing playbook {playbook.name}: {e}")
                results["failed"].append({
                    "playbook": playbook.name,
                    "error": str(e)
                })
        
        return results
    
    except Exception as e:
        logger.error(f"[SOAR] Error in execute_playbook: {e}")
        return results

