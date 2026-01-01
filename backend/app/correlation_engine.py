"""
Correlation Engine for Attack Chain Detection
Detects multi-stage attacks by correlating related alerts
"""
from datetime import datetime, timedelta
from sqlalchemy.orm import Session
from sqlalchemy import and_, or_
from typing import Optional, List
from app.models import Alert, CorrelatedAttack, ThreatType


# Attack patterns to detect (ordered sequences)
ATTACK_PATTERNS = [
    # Brute Force → Login Success → Privileged Access
    ["brute_force", "unauthorized_access", "unauthorized_access"],
    # SQL Injection → Admin Access
    ["sql_injection", "unauthorized_access"],
    # XSS → Data Exfiltration
    ["xss", "unauthorized_access"],
    # Multiple Failed Logins → Success → Privileged
    ["brute_force", "unauthorized_access"],
    # Suspicious IP → Multiple Attacks
    ["suspicious_ip", "sql_injection"],
    ["suspicious_ip", "xss"],
    ["suspicious_ip", "brute_force"],
]


def correlate_alerts(db: Session, new_alert: Alert) -> Optional[CorrelatedAttack]:
    """
    Correlate new alert with recent alerts to detect attack chains
    
    Args:
        db: Database session
        new_alert: Newly created alert to correlate
        
    Returns:
        CorrelatedAttack if pattern detected, None otherwise
    """
    if not new_alert.source_ip:
        return None
    
    # Time window for correlation (10 minutes)
    time_window = timedelta(minutes=10)
    window_start = datetime.utcnow() - time_window
    
    # Get recent alerts from same IP (and optionally same username)
    query = db.query(Alert).filter(
        and_(
            Alert.source_ip == new_alert.source_ip,
            Alert.created_at >= window_start,
            Alert.id != new_alert.id  # Exclude current alert
        )
    )
    
    # Optionally filter by username if available
    if new_alert.affected_user:
        query = query.filter(
            or_(
                Alert.affected_user == new_alert.affected_user,
                Alert.affected_user.is_(None)
            )
        )
    
    recent_alerts = query.order_by(Alert.created_at.asc()).all()
    
    # Add current alert to the list
    all_alerts = recent_alerts + [new_alert]
    
    if len(all_alerts) < 2:
        return None
    
    # Extract threat types from alerts
    threat_types = []
    alert_ids = []
    for alert in all_alerts:
        if alert.threat_type:
            threat_type_str = alert.threat_type.value if hasattr(alert.threat_type, 'value') else str(alert.threat_type)
            threat_types.append(threat_type_str)
            alert_ids.append(str(alert.id))
    
    # Check against attack patterns
    for pattern in ATTACK_PATTERNS:
        if matches_pattern(threat_types, pattern):
            return create_correlation(db, new_alert, all_alerts, pattern, alert_ids)
    
    return None


def matches_pattern(threat_types: List[str], pattern: List[str]) -> bool:
    """
    Check if threat types match an attack pattern
    
    Args:
        threat_types: List of threat type strings from alerts
        pattern: Attack pattern to match (ordered list)
        
    Returns:
        True if pattern matches, False otherwise
    """
    if len(pattern) > len(threat_types):
        return False
    
    # Check if all pattern elements exist in threat_types (in order)
    pattern_idx = 0
    for threat_type in threat_types:
        if pattern_idx < len(pattern) and threat_type == pattern[pattern_idx]:
            pattern_idx += 1
            if pattern_idx == len(pattern):
                return True
    
    return pattern_idx == len(pattern)


def create_correlation(
    db: Session,
    trigger_alert: Alert,
    all_alerts: List[Alert],
    pattern: List[str],
    alert_ids: List[str]
) -> CorrelatedAttack:
    """
    Create a correlated attack record
    
    Args:
        db: Database session
        trigger_alert: Alert that triggered the correlation
        all_alerts: All alerts in the chain
        pattern: Matched attack pattern
        alert_ids: List of alert IDs in the chain
        
    Returns:
        Created CorrelatedAttack object
    """
    # Check if correlation already exists for this IP and pattern
    existing = db.query(CorrelatedAttack).filter(
        and_(
            CorrelatedAttack.source_ip == trigger_alert.source_ip,
            CorrelatedAttack.attack_chain == " → ".join([p.replace("_", " ").title() for p in pattern])
        )
    ).first()
    
    if existing:
        # Update existing correlation
        existing.last_seen = datetime.utcnow()
        existing.alert_ids = ",".join(alert_ids)
        # Increase risk score
        existing.risk_score = min(existing.risk_score + 10, 100)
        db.commit()
        db.refresh(existing)
        return existing
    
    # Calculate risk score (sum of alert risk scores + bonus)
    total_risk = sum(alert.risk_score for alert in all_alerts if alert.risk_score)
    correlation_risk = min(total_risk // len(all_alerts) + 20, 100)
    
    # Create attack chain description
    attack_chain = " → ".join([p.replace("_", " ").title() for p in pattern])
    
    # Find first and last alert timestamps
    first_alert = min(all_alerts, key=lambda a: a.created_at if a.created_at else datetime.utcnow())
    last_alert = max(all_alerts, key=lambda a: a.created_at if a.created_at else datetime.utcnow())
    
    correlation = CorrelatedAttack(
        source_ip=trigger_alert.source_ip,
        username=trigger_alert.affected_user,
        attack_chain=attack_chain,
        risk_score=correlation_risk,
        alert_ids=",".join(alert_ids),
        first_seen=first_alert.created_at if first_alert.created_at else datetime.utcnow(),
        last_seen=last_alert.created_at if last_alert.created_at else datetime.utcnow()
    )
    
    db.add(correlation)
    db.commit()
    db.refresh(correlation)
    
    return correlation


def get_correlated_attacks(
    db: Session,
    limit: int = 10,
    source_ip: Optional[str] = None
) -> List[CorrelatedAttack]:
    """
    Get recent correlated attacks
    
    Args:
        db: Database session
        limit: Maximum number of attacks to return
        source_ip: Optional filter by source IP
        
    Returns:
        List of CorrelatedAttack objects
    """
    query = db.query(CorrelatedAttack)
    
    if source_ip:
        query = query.filter(CorrelatedAttack.source_ip == source_ip)
    
    return query.order_by(CorrelatedAttack.created_at.desc()).limit(limit).all()

