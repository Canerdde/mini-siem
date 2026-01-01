"""
Log Analysis Module for Mini SIEM
Analyzes logs and triggers threat detection
"""
from sqlalchemy.orm import Session
from typing import Optional
from app.models import Log, ThreatType
from app.detector import detector
from app.schemas import DetectionResult
from app.alerts import create_alert
from app.rule_engine import evaluate_rules
from app.correlation_engine import correlate_alerts
import json


def analyze_log(log: Log, db: Session) -> Optional[DetectionResult]:
    """
    Logu analiz eder ve tehdit varsa alarm üretir
    
    Args:
        log: Log object to analyze
        db: Database session
        
    Returns:
        DetectionResult if threat detected, None otherwise
    """
    # Convert log object to dictionary for detector
    log_data = {
        'source_ip': log.source_ip,
        'destination_ip': log.destination_ip,
        'source_port': log.source_port,
        'destination_port': log.destination_port,
        'protocol': log.protocol,
        'method': log.method,
        'path': log.path,
        'status_code': log.status_code,
        'user_agent': log.user_agent,
        'request_body': log.request_body,
        'response_body': log.response_body,
        'username': log.username,
        'event_type': log.event_type,
        'raw_log': log.raw_log
    }
    
    # Run threat detection (legacy detector)
    detection_result = detector.detect(log_data)
    
    # Run rule engine evaluation
    triggered_rules = evaluate_rules(db, log)
    
    # Process triggered rules first
    for rule_match in triggered_rules:
        rule = rule_match["rule"]
        count = rule_match["count"]
        field = rule_match["field"]
        field_value = rule_match["field_value"]
        
        # Create alert for triggered rule
        description = f"Rule '{rule.name}' triggered: {field}='{field_value}' occurred {count} times in {rule_match['time_window']} seconds"
        
        alert = create_alert(
            db=db,
            threat_type=rule.threat_type or ThreatType.UNKNOWN,
            severity=rule.severity,
            title=f"Rule Triggered: {rule.name}",
            description=description,
            source_ip=log.source_ip,
            destination_ip=log.destination_ip,
            affected_user=log.username,
            log_ids=str(log.id),
            alert_metadata=json.dumps({
                "rule_id": rule.id,
                "rule_name": rule.name,
                "field": field,
                "field_value": str(field_value),
                "count": count,
                "condition": rule_match["condition"],
                "time_window": rule_match["time_window"]
            })
        )
        
        # 🔗 Check for attack chain correlation
        try:
            correlate_alerts(db, alert)
        except Exception as e:
            # Log error but don't fail alert creation
            print(f"Error correlating alerts: {e}")
    
    # If threat detected by legacy detector, create alert
    if detection_result and detection_result.threat_detected:
        # Prepare metadata
        metadata_dict = {
            'log_id': log.id,
            'confidence': detection_result.confidence,
            'matched_pattern': detection_result.matched_pattern,
            **(detection_result.metadata or {})
        }
        
        # Create alert title
        title = f"{detection_result.threat_type.value.replace('_', ' ').title()} Detected"
        
        # Create alert
        alert = create_alert(
            db=db,
            threat_type=detection_result.threat_type,
            severity=detection_result.severity,
            title=title,
            description=detection_result.description or f"Threat detected: {detection_result.threat_type.value}",
            source_ip=log.source_ip,
            destination_ip=log.destination_ip,
            affected_user=log.username,
            log_ids=str(log.id),
            alert_metadata=json.dumps(metadata_dict)
        )
        
        # 🔗 Check for attack chain correlation
        try:
            correlate_alerts(db, alert)
        except Exception as e:
            # Log error but don't fail alert creation
            print(f"Error correlating alerts: {e}")
        
        return detection_result
    
    return None


def analyze_logs_batch(logs: list[Log], db: Session) -> list[DetectionResult]:
    """
    Batch analysis for multiple logs
    
    Args:
        logs: List of Log objects to analyze
        db: Database session
        
    Returns:
        List of DetectionResult objects (only threats detected)
    """
    results = []
    for log in logs:
        result = analyze_log(log, db)
        if result:
            results.append(result)
    
    return results

