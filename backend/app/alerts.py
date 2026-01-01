"""
Alert Management Module for Mini SIEM
Creates and manages security alerts
"""
from sqlalchemy.orm import Session
from datetime import datetime
from typing import Optional, List
import json
from app.models import Alert, AlertSeverity, AlertStatus, ThreatType
from app.schemas import AlertResponse, AlertUpdate
from app.websocket_manager import manager
from app.notifications import notify_alert
from app.risk_engine import calculate_risk_score
from app.mitre_mapper import get_mitre_technique_id
from app.soar_engine import execute_playbook


def create_alert(
    db: Session,
    threat_type: ThreatType,
    severity: AlertSeverity,
    title: str,
    description: str,
    source_ip: Optional[str] = None,
    destination_ip: Optional[str] = None,
    affected_user: Optional[str] = None,
    log_ids: Optional[str] = None,
    alert_metadata: Optional[str] = None
) -> Alert:
    """
    Create a new security alert
    
    Args:
        db: Database session
        threat_type: Type of threat detected
        severity: Severity level
        title: Alert title
        description: Alert description
        source_ip: Source IP address
        destination_ip: Destination IP address
        affected_user: Affected username
        log_ids: Comma-separated log IDs
        alert_metadata: JSON string with additional metadata
        
    Returns:
        Created Alert object
    """
    # 🎯 Map to MITRE ATT&CK technique
    mitre_id = get_mitre_technique_id(threat_type)
    
    alert = Alert(
        threat_type=threat_type,
        severity=severity,
        status=AlertStatus.NEW,
        title=title,
        description=description,
        source_ip=source_ip,
        destination_ip=destination_ip,
        affected_user=affected_user,
        log_ids=log_ids,
        alert_metadata=alert_metadata,
        mitre_id=mitre_id  # MITRE ATT&CK technique ID
    )
    
    db.add(alert)
    db.commit()
    db.refresh(alert)
    
    # 🎯 Calculate and set risk score
    try:
        alert.risk_score = calculate_risk_score(db, alert)
        db.commit()
        db.refresh(alert)
    except Exception as e:
        # Log error but don't fail alert creation
        print(f"Error calculating risk score: {e}")
        alert.risk_score = 0  # Default to 0 if calculation fails
    
    # 🔥 Real-time WebSocket broadcast (fire and forget)
    try:
        import asyncio
        alert_data = {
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
            "risk_score": alert.risk_score,
            "mitre_id": alert.mitre_id,  # MITRE ATT&CK Technique ID
        }
        # Use asyncio to run async function from sync context
        try:
            loop = asyncio.get_event_loop()
            if loop.is_running():
                # If loop is running, create a task
                asyncio.create_task(manager.broadcast_alert(alert_data))
            else:
                # If no loop is running, run it
                loop.run_until_complete(manager.broadcast_alert(alert_data))
        except RuntimeError:
            # If no event loop exists, create a new one
            asyncio.run(manager.broadcast_alert(alert_data))
    except Exception as e:
        # Log error but don't fail alert creation
        print(f"Error broadcasting alert via WebSocket: {e}")
    
    # 🔔 Send notifications (Email, Slack, Webhook)
    try:
        notify_alert(alert)
    except Exception as e:
        # Log error but don't fail alert creation
        print(f"Error sending notifications: {e}")
    
    # 🤖 Execute SOAR playbooks (automated response)
    try:
        playbook_results = execute_playbook(db, alert)
        if playbook_results["executed"]:
            print(f"[SOAR] ✅ Executed {len(playbook_results['executed'])} playbook(s) for alert {alert.id}")
        if playbook_results["failed"]:
            print(f"[SOAR] ⚠️ Failed to execute {len(playbook_results['failed'])} playbook(s) for alert {alert.id}")
    except Exception as e:
        # Log error but don't fail alert creation
        print(f"Error executing SOAR playbooks: {e}")
    
    return alert


def get_alert(db: Session, alert_id: int) -> Optional[Alert]:
    """
    Get alert by ID
    
    Args:
        db: Database session
        alert_id: Alert ID
        
    Returns:
        Alert object or None
    """
    return db.query(Alert).filter(Alert.id == alert_id).first()


def get_alerts(
    db: Session,
    skip: int = 0,
    limit: int = 100,
    status: Optional[AlertStatus] = None,
    severity: Optional[AlertSeverity] = None,
    threat_type: Optional[ThreatType] = None
) -> List[Alert]:
    """
    Get alerts with filtering
    
    Args:
        db: Database session
        skip: Number of records to skip
        limit: Maximum number of records to return
        status: Filter by status
        severity: Filter by severity
        threat_type: Filter by threat type
        
    Returns:
        List of Alert objects
    """
    query = db.query(Alert)
    
    if status:
        query = query.filter(Alert.status == status)
    if severity:
        query = query.filter(Alert.severity == severity)
    if threat_type:
        query = query.filter(Alert.threat_type == threat_type)
    
    return query.order_by(Alert.timestamp.desc()).offset(skip).limit(limit).all()


def update_alert(
    db: Session,
    alert_id: int,
    alert_update: AlertUpdate
) -> Optional[Alert]:
    """
    Update alert (status, assignment, notes, etc.)
    
    Args:
        db: Database session
        alert_id: Alert ID
        alert_update: Update data
        
    Returns:
        Updated Alert object or None
    """
    alert = get_alert(db, alert_id)
    if not alert:
        return None
    
    # Update status
    if alert_update.status:
        alert.status = alert_update.status
        if alert_update.status == AlertStatus.RESOLVED:
            alert.resolved_at = datetime.utcnow()
        elif alert_update.status == AlertStatus.FALSE_POSITIVE:
            # When marked as false positive, also set resolved_at
            alert.resolved_at = datetime.utcnow()
    
    # Update resolved_by
    if alert_update.resolved_by:
        alert.resolved_by = alert_update.resolved_by
    
    # Update assigned_to
    if alert_update.assigned_to is not None:
        alert.assigned_to = alert_update.assigned_to
    
    # Update notes
    if alert_update.notes is not None:
        alert.notes = alert_update.notes
    
    db.commit()
    db.refresh(alert)
    
    # 🔥 Broadcast alert update via WebSocket
    try:
        import asyncio
        alert_data = {
            "id": alert.id,
            "threat_type": alert.threat_type.value if alert.threat_type else None,
            "severity": alert.severity.value if alert.severity else None,
            "status": alert.status.value if alert.status else None,
            "title": alert.title,
            "description": alert.description,
            "source_ip": alert.source_ip,
            "assigned_to": alert.assigned_to,
            "updated_at": alert.updated_at.isoformat() if alert.updated_at else None,
        }
        try:
            loop = asyncio.get_event_loop()
            if loop.is_running():
                asyncio.create_task(manager.broadcast({
                    "event": "ALERT_UPDATED",
                    "data": alert_data
                }))
            else:
                loop.run_until_complete(manager.broadcast({
                    "event": "ALERT_UPDATED",
                    "data": alert_data
                }))
        except RuntimeError:
            asyncio.run(manager.broadcast({
                "event": "ALERT_UPDATED",
                "data": alert_data
            }))
    except Exception as e:
        print(f"Error broadcasting alert update via WebSocket: {e}")
    
    return alert


def delete_alert(db: Session, alert_id: int) -> bool:
    """
    Delete alert
    
    Args:
        db: Database session
        alert_id: Alert ID
        
    Returns:
        True if deleted, False otherwise
    """
    alert = get_alert(db, alert_id)
    if not alert:
        return False
    
    db.delete(alert)
    db.commit()
    return True


def recalculate_risk_scores(db: Session) -> int:
    """
    Recalculate risk scores for all alerts
    
    Args:
        db: Database session
        
    Returns:
        Number of alerts updated
    """
    from app.risk_engine import calculate_risk_score
    
    alerts = db.query(Alert).all()
    updated_count = 0
    
    for alert in alerts:
        try:
            new_score = calculate_risk_score(db, alert)
            alert.risk_score = new_score
            updated_count += 1
        except Exception as e:
            print(f"Error calculating risk score for alert {alert.id}: {e}")
            continue
    
    db.commit()
    return updated_count

