"""
Pydantic schemas for request/response validation
"""
from pydantic import BaseModel, Field
from typing import Optional, List
from datetime import datetime
from app.models import AlertSeverity, AlertStatus, ThreatType


# Log Schemas
class LogBase(BaseModel):
    source_ip: Optional[str] = None
    destination_ip: Optional[str] = None
    source_port: Optional[int] = None
    destination_port: Optional[int] = None
    protocol: Optional[str] = None
    method: Optional[str] = None
    path: Optional[str] = None
    status_code: Optional[int] = None
    user_agent: Optional[str] = None
    request_body: Optional[str] = None
    response_body: Optional[str] = None
    username: Optional[str] = None
    event_type: Optional[str] = None
    raw_log: Optional[str] = None


class LogCreate(LogBase):
    timestamp: Optional[datetime] = None


class LogResponse(LogBase):
    id: int
    timestamp: datetime
    created_at: datetime
    
    class Config:
        from_attributes = True


# Alert Schemas
class AlertBase(BaseModel):
    severity: AlertSeverity = AlertSeverity.MEDIUM
    threat_type: ThreatType
    title: str
    description: str
    source_ip: Optional[str] = None
    destination_ip: Optional[str] = None
    affected_user: Optional[str] = None
    log_ids: Optional[str] = None
    alert_metadata: Optional[str] = None


class AlertCreate(AlertBase):
    pass


class AlertResponse(AlertBase):
    id: int
    timestamp: datetime
    status: AlertStatus
    resolved_at: Optional[datetime] = None
    resolved_by: Optional[str] = None
    assigned_to: Optional[str] = None
    notes: Optional[str] = None
    risk_score: int = 0
    mitre_id: Optional[str] = None  # MITRE ATT&CK Technique ID
    created_at: datetime
    updated_at: Optional[datetime] = None
    
    class Config:
        from_attributes = True


class AlertUpdate(BaseModel):
    status: Optional[AlertStatus] = None
    resolved_by: Optional[str] = None
    assigned_to: Optional[str] = None
    notes: Optional[str] = None


# Detection Schemas
class DetectionResult(BaseModel):
    """Result of threat detection"""
    threat_detected: bool
    threat_type: Optional[ThreatType] = None
    severity: Optional[AlertSeverity] = None
    confidence: float = Field(ge=0.0, le=1.0)  # 0.0 to 1.0
    description: Optional[str] = None
    matched_pattern: Optional[str] = None
    metadata: Optional[dict] = None


class DetectionRequest(BaseModel):
    """Request for threat detection"""
    log_data: dict
    log_id: Optional[int] = None


# Statistics Schemas
class ThreatStatistics(BaseModel):
    """Threat statistics"""
    total_alerts: int
    alerts_by_severity: dict
    alerts_by_type: dict
    recent_alerts: List[AlertResponse]


class DashboardStats(BaseModel):
    """Dashboard statistics"""
    total_logs: int
    total_alerts: int
    alerts_today: int
    critical_alerts: int
    threat_distribution: dict
    top_source_ips: List[dict]
    recent_alerts: List[AlertResponse]


# Detection Rule Schemas
class DetectionRuleBase(BaseModel):
    """Base detection rule schema"""
    name: str = Field(..., min_length=1, max_length=100)
    description: Optional[str] = None
    pattern: str = Field(..., description="JSON string with rule config: {\"field\": \"source_ip\", \"condition\": \"> 10\", \"time_window\": 300}")
    threat_type: ThreatType
    severity: AlertSeverity
    enabled: bool = True


class DetectionRuleCreate(DetectionRuleBase):
    """Schema for creating a detection rule"""
    pass


class DetectionRuleUpdate(BaseModel):
    """Schema for updating a detection rule"""
    name: Optional[str] = Field(None, min_length=1, max_length=100)
    description: Optional[str] = None
    pattern: Optional[str] = None
    threat_type: Optional[ThreatType] = None
    severity: Optional[AlertSeverity] = None
    enabled: Optional[bool] = None


class DetectionRuleResponse(DetectionRuleBase):
    """Schema for detection rule response"""
    id: int
    created_at: datetime
    updated_at: Optional[datetime] = None
    
    class Config:
        from_attributes = True


# Correlated Attack Schemas
class CorrelatedAttackBase(BaseModel):
    """Base correlated attack schema"""
    source_ip: str
    username: Optional[str] = None
    attack_chain: str
    risk_score: int = 0
    alert_ids: Optional[str] = None


class CorrelatedAttackResponse(CorrelatedAttackBase):
    """Schema for correlated attack response"""
    id: int
    first_seen: datetime
    last_seen: datetime
    created_at: datetime
    updated_at: Optional[datetime] = None
    
    class Config:
        from_attributes = True


# MITRE ATT&CK Schemas
class MitreTechniqueStats(BaseModel):
    """MITRE technique statistics"""
    mitre_id: str
    name: str
    tactic: str
    count: int
    description: Optional[str] = None


class MitreStatisticsResponse(BaseModel):
    """MITRE statistics response"""
    total_mitre_alerts: int
    techniques: List[MitreTechniqueStats]
    tactics: dict


# SOAR Playbook Schemas
class PlaybookBase(BaseModel):
    """Base playbook schema"""
    name: str = Field(..., min_length=1, max_length=100)
    description: Optional[str] = None
    trigger: str = Field(..., description="Threat type trigger: brute_force, sql_injection, xss, etc.")
    severity: Optional[str] = Field(None, description="Optional severity filter: low, medium, high, critical")
    action: str = Field(..., description="Action to execute: block_ip, send_email, send_slack, webhook, auto_resolve, isolate")
    action_config: Optional[str] = Field(None, description="JSON string for action-specific config (e.g., webhook URL)")
    enabled: bool = True


class PlaybookCreate(PlaybookBase):
    """Schema for creating a playbook"""
    pass


class PlaybookUpdate(BaseModel):
    """Schema for updating a playbook"""
    name: Optional[str] = Field(None, min_length=1, max_length=100)
    description: Optional[str] = None
    trigger: Optional[str] = None
    severity: Optional[str] = None
    action: Optional[str] = None
    action_config: Optional[str] = None
    enabled: Optional[bool] = None


class PlaybookResponse(PlaybookBase):
    """Schema for playbook response"""
    id: int
    execution_count: Optional[int] = 0
    last_executed: Optional[datetime] = None
    created_at: datetime
    updated_at: Optional[datetime] = None
    
    class Config:
        from_attributes = True

