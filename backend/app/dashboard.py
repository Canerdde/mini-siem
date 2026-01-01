"""
Dashboard API Module for Mini SIEM
Generates statistics and dashboard data
"""
from sqlalchemy.orm import Session
from sqlalchemy import func, desc, text
from datetime import datetime, timedelta
from typing import Dict, List
from app.models import Log, Alert, AlertSeverity, ThreatType, CorrelatedAttack
from app.schemas import DashboardStats, AlertResponse


def get_dashboard_data(db: Session) -> Dict:
    """
    Get comprehensive dashboard statistics
    
    Args:
        db: Database session
        
    Returns:
        Dictionary with dashboard statistics
    """
    # Total logs count
    total_logs = db.query(func.count(Log.id)).scalar() or 0
    
    # Total alerts count
    total_alerts = db.query(func.count(Alert.id)).scalar() or 0
    
    # Alerts today
    today_start = datetime.utcnow().replace(hour=0, minute=0, second=0, microsecond=0)
    alerts_today = db.query(func.count(Alert.id)).filter(
        Alert.created_at >= today_start
    ).scalar() or 0
    
    # Critical alerts count
    critical_alerts = db.query(func.count(Alert.id)).filter(
        Alert.severity == AlertSeverity.CRITICAL
    ).scalar() or 0
    
    # Severity distribution
    severity_counts = (
        db.query(Alert.severity, func.count(Alert.id))
        .group_by(Alert.severity)
        .all()
    )
    
    severity_map = {
        AlertSeverity.CRITICAL: 0,
        AlertSeverity.HIGH: 0,
        AlertSeverity.MEDIUM: 0,
        AlertSeverity.LOW: 0
    }
    
    for severity, count in severity_counts:
        if severity in severity_map:
            severity_map[severity] = count
    
    # Threat type distribution
    threat_type_counts = (
        db.query(Alert.threat_type, func.count(Alert.id))
        .group_by(Alert.threat_type)
        .all()
    )
    
    threat_distribution = {
        threat_type.value: count
        for threat_type, count in threat_type_counts
    }
    
    # Top source IPs by log count
    top_source_ips = (
        db.query(
            Log.source_ip,
            func.count(Log.id).label("count")
        )
        .filter(Log.source_ip.isnot(None))
        .group_by(Log.source_ip)
        .order_by(desc("count"))
        .limit(10)
        .all()
    )
    
    # Top source IPs by alert count
    top_alert_ips = (
        db.query(
            Alert.source_ip,
            func.count(Alert.id).label("count")
        )
        .filter(Alert.source_ip.isnot(None))
        .group_by(Alert.source_ip)
        .order_by(desc("count"))
        .limit(10)
        .all()
    )
    
    # Recent alerts (last 10)
    recent_alerts_query = (
        db.query(Alert)
        .order_by(desc(Alert.timestamp))
        .limit(10)
        .all()
    )
    
    recent_alerts = [
        {
            "id": alert.id,
            "threat_type": alert.threat_type.value if alert.threat_type else None,
            "severity": alert.severity.value if alert.severity else None,
            "title": alert.title,
            "source_ip": alert.source_ip,
            "affected_user": alert.affected_user,
            "timestamp": alert.timestamp.isoformat() if alert.timestamp else None,
            "status": alert.status.value if alert.status else None,
            "mitre_id": alert.mitre_id,  # MITRE ATT&CK Technique ID
            "risk_score": alert.risk_score  # Risk score
        }
        for alert in recent_alerts_query
    ]
    
    # Logs in last 24 hours
    last_24h = datetime.utcnow() - timedelta(hours=24)
    logs_24h = db.query(func.count(Log.id)).filter(
        Log.timestamp >= last_24h
    ).scalar() or 0
    
    # Alerts in last 24 hours
    alerts_24h = db.query(func.count(Alert.id)).filter(
        Alert.timestamp >= last_24h
    ).scalar() or 0
    
    # Status distribution
    status_counts = (
        db.query(Alert.status, func.count(Alert.id))
        .group_by(Alert.status)
        .all()
    )
    
    status_distribution = {
        status.value: count
        for status, count in status_counts
    }
    
    return {
        "total_logs": total_logs,
        "total_alerts": total_alerts,
        "alerts_today": alerts_today,
        "critical_alerts": critical_alerts,
        "logs_24h": logs_24h,
        "alerts_24h": alerts_24h,
        "severity_distribution": {
            "critical": severity_map[AlertSeverity.CRITICAL],
            "high": severity_map[AlertSeverity.HIGH],
            "medium": severity_map[AlertSeverity.MEDIUM],
            "low": severity_map[AlertSeverity.LOW]
        },
        "threat_distribution": threat_distribution,
        "status_distribution": status_distribution,
        "top_source_ips": [
            {"ip": ip, "count": count}
            for ip, count in top_source_ips
        ],
        "top_alert_ips": [
            {"ip": ip, "count": count}
            for ip, count in top_alert_ips
        ],
        "recent_alerts": recent_alerts,
        "attack_chains": get_attack_chains(db, limit=5)  # Top 5 attack chains
    }


def get_threat_statistics(db: Session) -> Dict:
    """
    Get detailed threat statistics
    
    Args:
        db: Database session
        
    Returns:
        Dictionary with threat statistics
    """
    # Alerts by threat type
    alerts_by_type = (
        db.query(
            Alert.threat_type,
            func.count(Alert.id).label("count")
        )
        .group_by(Alert.threat_type)
        .order_by(desc("count"))
        .all()
    )
    
    # Alerts by severity
    alerts_by_severity = (
        db.query(
            Alert.severity,
            func.count(Alert.id).label("count")
        )
        .group_by(Alert.severity)
        .all()
    )
    
    # Recent alerts
    recent_alerts = (
        db.query(Alert)
        .order_by(desc(Alert.timestamp))
        .limit(20)
        .all()
    )
    
    return {
        "alerts_by_type": {
            threat_type.value: count
            for threat_type, count in alerts_by_type
        },
        "alerts_by_severity": {
            severity.value: count
            for severity, count in alerts_by_severity
        },
        "recent_alerts": [
            {
                "id": alert.id,
                "threat_type": alert.threat_type.value if alert.threat_type else None,
                "severity": alert.severity.value if alert.severity else None,
                "title": alert.title,
                "source_ip": alert.source_ip,
                "timestamp": alert.timestamp.isoformat() if alert.timestamp else None
            }
            for alert in recent_alerts
        ]
    }


def get_timeline_data(db: Session, hours: int = 24) -> Dict:
    """
    Get timeline data for charts (logs and alerts over time)
    
    Args:
        db: Database session
        hours: Number of hours to look back
        
    Returns:
        Dictionary with timeline data
    """
    start_time = datetime.utcnow() - timedelta(hours=hours)
    
    # Logs per hour (using PostgreSQL date_trunc)
    # Using text() for PostgreSQL-specific function
    hour_trunc = func.date_trunc(text("'hour'"), Log.timestamp)
    logs_per_hour = (
        db.query(
            hour_trunc.label('hour'),
            func.count(Log.id).label('count')
        )
        .filter(Log.timestamp >= start_time)
        .group_by(hour_trunc)
        .order_by('hour')
        .all()
    )
    
    # Alerts per hour (using PostgreSQL date_trunc)
    alert_hour_trunc = func.date_trunc(text("'hour'"), Alert.timestamp)
    alerts_per_hour = (
        db.query(
            alert_hour_trunc.label('hour'),
            func.count(Alert.id).label('count')
        )
        .filter(Alert.timestamp >= start_time)
        .group_by(alert_hour_trunc)
        .order_by('hour')
        .all()
    )
    
    return {
        "logs_timeline": [
            {
                "time": hour.isoformat() if hour else None,
                "count": count
            }
            for hour, count in logs_per_hour
        ],
        "alerts_timeline": [
            {
                "time": hour.isoformat() if hour else None,
                "count": count
            }
            for hour, count in alerts_per_hour
        ]
    }


def get_attack_chains(db: Session, limit: int = 10) -> List[Dict]:
    """
    Get recent correlated attack chains
    
    Args:
        db: Database session
        limit: Maximum number of attack chains to return
        
    Returns:
        List of correlated attack dictionaries
    """
    attacks = (
        db.query(CorrelatedAttack)
        .order_by(CorrelatedAttack.created_at.desc())
        .limit(limit)
        .all()
    )
    
    return [
        {
            "id": attack.id,
            "source_ip": attack.source_ip,
            "username": attack.username,
            "attack_chain": attack.attack_chain,
            "risk_score": attack.risk_score,
            "alert_ids": attack.alert_ids,
            "first_seen": attack.first_seen.isoformat() if attack.first_seen else None,
            "last_seen": attack.last_seen.isoformat() if attack.last_seen else None,
            "created_at": attack.created_at.isoformat() if attack.created_at else None
        }
        for attack in attacks
    ]


def get_mitre_statistics(db: Session) -> Dict:
    """
    Get MITRE ATT&CK statistics - count alerts by MITRE technique
    
    Args:
        db: Database session
        
    Returns:
        Dictionary with MITRE statistics
    """
    # Count alerts by MITRE technique ID
    mitre_counts = (
        db.query(
            Alert.mitre_id,
            func.count(Alert.id).label("count")
        )
        .filter(Alert.mitre_id.isnot(None))
        .group_by(Alert.mitre_id)
        .order_by(desc("count"))
        .all()
    )
    
    # Get tactic distribution
    from app.mitre_mapper import MITRE_MAP
    
    tactic_counts = {}
    technique_details = {}
    
    for mitre_id, count in mitre_counts:
        # Find the threat type that maps to this MITRE ID
        for threat_type, mitre_info in MITRE_MAP.items():
            if mitre_info["id"] == mitre_id:
                tactic = mitre_info.get("tactic", "Unknown")
                tactic_counts[tactic] = tactic_counts.get(tactic, 0) + count
                
                technique_details[mitre_id] = {
                    "id": mitre_id,
                    "name": mitre_info.get("name", "Unknown"),
                    "tactic": tactic,
                    "count": count,
                    "description": mitre_info.get("description", "")
                }
                break
    
    return {
        "techniques": [
            {
                "mitre_id": mitre_id,
                "name": details["name"],
                "tactic": details["tactic"],
                "count": details["count"],
                "description": details["description"]
            }
            for mitre_id, details in technique_details.items()
        ],
        "tactics": tactic_counts,
        "total_mitre_alerts": sum(count for _, count in mitre_counts)
    }

