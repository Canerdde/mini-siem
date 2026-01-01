"""
Risk Score Engine for Mini SIEM
Calculates risk scores for alerts based on multiple factors
"""
from sqlalchemy.orm import Session
from sqlalchemy import func
from datetime import datetime, timedelta
from typing import Optional
from app.models import Alert, Log, AlertSeverity


# Severity base scores
SEVERITY_SCORE = {
    AlertSeverity.LOW: 10,
    AlertSeverity.MEDIUM: 30,
    AlertSeverity.HIGH: 60,
    AlertSeverity.CRITICAL: 80
}


def calculate_risk_score(
    db: Session,
    alert: Alert,
    time_window: int = 300
) -> int:
    """
    Calculate risk score for an alert based on multiple factors
    
    Factors:
    1. Severity weight (base score)
    2. Frequency weight (same IP alerts in time window)
    3. Historical behavior (total alerts from same IP)
    4. Time factor (recent alerts weighted more)
    5. Threat type weight (some threats are more dangerous)
    
    Args:
        db: Database session
        alert: Alert object to calculate risk for
        time_window: Time window in seconds for frequency calculation
        
    Returns:
        Risk score (0-100)
    """
    score = 0
    
    # 1️⃣ Severity weight (base score)
    severity_base = SEVERITY_SCORE.get(alert.severity, 10)
    score += severity_base
    
    if not alert.source_ip:
        # If no source IP, return base score
        return min(score, 100)
    
    # 2️⃣ Frequency weight (same IP alerts in time window)
    since = datetime.utcnow() - timedelta(seconds=time_window)
    
    recent_count = (
        db.query(func.count(Alert.id))
        .filter(
            Alert.source_ip == alert.source_ip,
            Alert.created_at >= since,
            Alert.id != alert.id  # Exclude current alert
        )
        .scalar()
    ) or 0
    
    # Frequency bonus: +5 per alert, max +30
    frequency_bonus = min(recent_count * 5, 30)
    score += frequency_bonus
    
    # 3️⃣ Historical behavior (total alerts from same IP)
    total_historical = (
        db.query(func.count(Alert.id))
        .filter(
            Alert.source_ip == alert.source_ip,
            Alert.id != alert.id  # Exclude current alert
        )
        .scalar()
    ) or 0
    
    # Historical bonus: +15 if IP has > 20 previous alerts
    if total_historical > 20:
        score += 15
    elif total_historical > 10:
        score += 10
    elif total_historical > 5:
        score += 5
    
    # 4️⃣ Time factor (very recent alerts get bonus)
    if alert.created_at:
        time_diff = (datetime.utcnow() - alert.created_at.replace(tzinfo=None)).total_seconds()
        if time_diff < 60:  # Within last minute
            score += 5
        elif time_diff < 300:  # Within last 5 minutes
            score += 3
    
    # 5️⃣ Threat type weight
    threat_type_bonus = 0
    if alert.threat_type:
        threat_weights = {
            "sql_injection": 10,
            "xss": 8,
            "brute_force": 7,
            "malicious_payload": 10,
            "unauthorized_access": 6,
            "suspicious_ip": 5
        }
        threat_type_str = alert.threat_type.value if hasattr(alert.threat_type, 'value') else str(alert.threat_type)
        threat_type_bonus = threat_weights.get(threat_type_str, 0)
    
    score += threat_type_bonus
    
    # 6️⃣ Cap score to 0-100
    return min(max(score, 0), 100)


def get_risk_level(risk_score: int) -> str:
    """
    Get risk level category based on score
    
    Args:
        risk_score: Risk score (0-100)
        
    Returns:
        Risk level: "low", "medium", "high", "critical"
    """
    if risk_score >= 80:
        return "critical"
    elif risk_score >= 60:
        return "high"
    elif risk_score >= 40:
        return "medium"
    else:
        return "low"


def get_risk_color(risk_score: int) -> str:
    """
    Get color code for risk score (for UI)
    
    Args:
        risk_score: Risk score (0-100)
        
    Returns:
        Color code (hex or CSS color)
    """
    if risk_score >= 80:
        return "#FF4444"  # Red
    elif risk_score >= 60:
        return "#FF8800"  # Orange
    elif risk_score >= 40:
        return "#FFAA00"  # Yellow
    else:
        return "#00AA00"  # Green

