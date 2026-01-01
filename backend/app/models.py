"""
Database models for Mini SIEM
"""
from sqlalchemy import Column, Integer, String, DateTime, Text, Boolean, Enum as SQLEnum
from sqlalchemy.sql import func
from datetime import datetime
import enum
from app.database import Base


class AlertSeverity(str, enum.Enum):
    """Alert severity levels"""
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class AlertStatus(str, enum.Enum):
    """Alert status"""
    NEW = "new"
    IN_PROGRESS = "in_progress"
    RESOLVED = "resolved"
    FALSE_POSITIVE = "false_positive"


class ThreatType(str, enum.Enum):
    """Types of security threats"""
    BRUTE_FORCE = "brute_force"
    SQL_INJECTION = "sql_injection"
    XSS = "xss"
    SUSPICIOUS_IP = "suspicious_ip"
    UNAUTHORIZED_ACCESS = "unauthorized_access"
    MALICIOUS_PAYLOAD = "malicious_payload"
    RATE_LIMIT_EXCEEDED = "rate_limit_exceeded"
    UNKNOWN = "unknown"


class Log(Base):
    """Log entry model"""
    __tablename__ = "logs"
    
    id = Column(Integer, primary_key=True, index=True)
    timestamp = Column(DateTime(timezone=True), server_default=func.now(), index=True)
    source_ip = Column(String(45), index=True)  # IPv6 support
    destination_ip = Column(String(45), index=True)
    source_port = Column(Integer)
    destination_port = Column(Integer)
    protocol = Column(String(10))
    method = Column(String(10))  # HTTP method
    path = Column(String(500))
    status_code = Column(Integer, index=True)
    user_agent = Column(String(500))
    request_body = Column(Text)
    response_body = Column(Text)
    username = Column(String(100), index=True)
    event_type = Column(String(50), index=True)  # login, request, etc.
    raw_log = Column(Text)  # Original log line
    created_at = Column(DateTime(timezone=True), server_default=func.now())


class Alert(Base):
    """Security alert model"""
    __tablename__ = "alerts"
    
    id = Column(Integer, primary_key=True, index=True)
    timestamp = Column(DateTime(timezone=True), server_default=func.now(), index=True)
    severity = Column(SQLEnum(AlertSeverity), index=True, default=AlertSeverity.MEDIUM)
    status = Column(SQLEnum(AlertStatus), index=True, default=AlertStatus.NEW)
    threat_type = Column(SQLEnum(ThreatType), index=True)
    title = Column(String(200))
    description = Column(Text)
    source_ip = Column(String(45), index=True)
    destination_ip = Column(String(45))
    affected_user = Column(String(100))
    log_ids = Column(String(500))  # Comma-separated log IDs related to this alert
    alert_metadata = Column(Text)  # JSON string for additional data (renamed from metadata to avoid SQLAlchemy conflict)
    resolved_at = Column(DateTime(timezone=True), nullable=True)
    resolved_by = Column(String(100), nullable=True)
    assigned_to = Column(String(100), nullable=True, index=True)  # User assigned to investigate
    notes = Column(Text, nullable=True)  # SOC notes/comments
    risk_score = Column(Integer, default=0, index=True)  # Risk score (0-100)
    mitre_id = Column(String(20), nullable=True, index=True)  # MITRE ATT&CK Technique ID (e.g., T1110)
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    updated_at = Column(DateTime(timezone=True), onupdate=func.now())


class DetectionRule(Base):
    """Detection rule model for custom rules"""
    __tablename__ = "detection_rules"
    
    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(100), unique=True, index=True)
    description = Column(Text)
    pattern = Column(Text)  # Regex pattern or rule logic
    threat_type = Column(SQLEnum(ThreatType))
    severity = Column(SQLEnum(AlertSeverity))
    enabled = Column(Boolean, default=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    updated_at = Column(DateTime(timezone=True), onupdate=func.now())


class CorrelatedAttack(Base):
    """Correlated attack chain model"""
    __tablename__ = "correlated_attacks"
    
    id = Column(Integer, primary_key=True, index=True)
    source_ip = Column(String(45), index=True)
    username = Column(String(100), nullable=True, index=True)
    attack_chain = Column(String(200))  # e.g. "BruteForce → Login → PrivEsc"
    risk_score = Column(Integer, default=0, index=True)
    alert_ids = Column(String(500))  # Comma-separated alert IDs in the chain
    first_seen = Column(DateTime(timezone=True))
    last_seen = Column(DateTime(timezone=True))
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    updated_at = Column(DateTime(timezone=True), onupdate=func.now())


class MitreTechnique(Base):
    """MITRE ATT&CK Technique model"""
    __tablename__ = "mitre_techniques"
    
    id = Column(Integer, primary_key=True, index=True)
    technique_id = Column(String(20), unique=True, index=True)  # T1110, T1190, etc.
    name = Column(String(200))
    tactic = Column(String(100), index=True)  # Initial Access, Execution, Credential Access, etc.
    description = Column(Text)
    created_at = Column(DateTime(timezone=True), server_default=func.now())


class Playbook(Base):
    """SOAR Playbook model for automated response actions"""
    __tablename__ = "playbooks"
    
    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(100), unique=True, index=True)
    description = Column(Text, nullable=True)
    trigger = Column(String(50), index=True)  # threat_type: brute_force, sql_injection, etc.
    severity = Column(String(20), nullable=True, index=True)  # low, medium, high, critical (optional filter)
    action = Column(String(50), nullable=False)  # block_ip, send_email, send_slack, webhook, auto_resolve, isolate
    action_config = Column(Text, nullable=True)  # JSON string for action-specific config (webhook URL, etc.)
    enabled = Column(Boolean, default=True, index=True)
    execution_count = Column(Integer, default=0)  # Track how many times this playbook has been executed
    last_executed = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    updated_at = Column(DateTime(timezone=True), onupdate=func.now())

