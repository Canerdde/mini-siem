"""
Rule Engine for Dynamic Threat Detection
Allows creating detection rules without code changes
"""
from datetime import datetime, timedelta
from sqlalchemy.orm import Session
from sqlalchemy import and_, func
from typing import List, Dict, Any
from app.models import DetectionRule, Log


def evaluate_rules(db: Session, log: Log) -> List[Dict[str, Any]]:
    """
    Evaluate all enabled detection rules against a log entry
    
    Args:
        db: Database session
        log: Log entry to evaluate
        
    Returns:
        List of triggered rules with metadata
    """
    # Get all enabled rules
    rules = db.query(DetectionRule).filter(
        DetectionRule.enabled == True
    ).all()
    
    triggered = []
    
    for rule in rules:
        try:
            # Parse rule configuration
            # Rule format: {"field": "source_ip", "condition": "> 10", "time_window": 300}
            rule_config = {}
            if rule.pattern:
                # Try to parse JSON pattern
                import json
                try:
                    rule_config = json.loads(rule.pattern)
                except:
                    # If not JSON, skip this rule
                    continue
            
            field = rule_config.get("field")
            condition_str = rule_config.get("condition", "")
            time_window = rule_config.get("time_window", 300)
            
            if not field:
                continue
            
            # Get field value from log
            field_value = getattr(log, field, None)
            if field_value is None:
                continue
            
            # Calculate time window
            since = datetime.utcnow() - timedelta(seconds=time_window)
            
            # Count matching logs in time window
            count = db.query(func.count(Log.id)).filter(
                and_(
                    getattr(Log, field) == field_value,
                    Log.timestamp >= since
                )
            ).scalar()
            
            # Evaluate condition (e.g., "> 10", "== 5", ">= 3")
            condition_parts = condition_str.strip().split()
            if len(condition_parts) >= 2:
                operator = condition_parts[0]
                threshold = int(condition_parts[1])
                
                condition_met = False
                if operator == ">":
                    condition_met = count > threshold
                elif operator == ">=":
                    condition_met = count >= threshold
                elif operator == "==":
                    condition_met = count == threshold
                elif operator == "<":
                    condition_met = count < threshold
                elif operator == "<=":
                    condition_met = count <= threshold
                elif operator == "!=":
                    condition_met = count != threshold
                
                if condition_met:
                    triggered.append({
                        "rule": rule,
                        "count": count,
                        "field": field,
                        "field_value": field_value,
                        "condition": condition_str,
                        "time_window": time_window
                    })
        except Exception as e:
            # Log error but continue with other rules
            print(f"Error evaluating rule {rule.id}: {e}")
            continue
    
    return triggered


def evaluate_rules_simple(db: Session, log: Log, rule: DetectionRule) -> bool:
    """
    Evaluate a single rule (simplified version for direct field matching)
    
    Args:
        db: Database session
        log: Log entry to evaluate
        rule: Detection rule to evaluate
        
    Returns:
        True if rule is triggered, False otherwise
    """
    if not rule.enabled:
        return False
    
    # Parse rule pattern as JSON
    import json
    try:
        rule_config = json.loads(rule.pattern) if rule.pattern else {}
    except:
        return False
    
    field = rule_config.get("field")
    condition_str = rule_config.get("condition", "")
    time_window = rule_config.get("time_window", 300)
    
    if not field or not hasattr(log, field):
        return False
    
    field_value = getattr(log, field)
    since = datetime.utcnow() - timedelta(seconds=time_window)
    
    # Count matching logs
    count = db.query(func.count(Log.id)).filter(
        and_(
            getattr(Log, field) == field_value,
            Log.timestamp >= since
        )
    ).scalar()
    
    # Evaluate condition
    condition_parts = condition_str.strip().split()
    if len(condition_parts) >= 2:
        operator = condition_parts[0]
        threshold = int(condition_parts[1])
        
        if operator == ">":
            return count > threshold
        elif operator == ">=":
            return count >= threshold
        elif operator == "==":
            return count == threshold
        elif operator == "<":
            return count < threshold
        elif operator == "<=":
            return count <= threshold
    
    return False

