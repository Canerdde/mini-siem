"""
Configuration settings for Mini SIEM
"""
from pydantic_settings import BaseSettings
from typing import Optional


class Settings(BaseSettings):
    """Application settings"""
    
    # Database
    DATABASE_URL: str = "postgresql://siem_user:siem_password@localhost:5432/siem_db"
    
    # Redis
    REDIS_HOST: str = "localhost"
    REDIS_PORT: int = 6379
    REDIS_DB: int = 0
    
    # API
    API_V1_PREFIX: str = "/api/v1"
    PROJECT_NAME: str = "Mini SIEM"
    VERSION: str = "1.0.0"
    
    # Security Detection Thresholds
    FAILED_LOGIN_THRESHOLD: int = 5  # Failed login attempts before alert
    SUSPICIOUS_IP_THRESHOLD: int = 10  # Requests from same IP
    BRUTE_FORCE_WINDOW: int = 300  # 5 minutes in seconds
    SQL_INJECTION_PATTERNS: list = [
        r"('|(\\')|(;)|(--)|(/\*)|(\*/)|(xp_)|(sp_)|(exec)|(execute)|(union)|(select))",
        r"(union.*select)",
        r"(select.*from)",
        r"(drop.*table)",
        r"(delete.*from)",
        r"(insert.*into)",
    ]
    
    XSS_PATTERNS: list = [
        r"<script[^>]*>.*?</script>",
        r"javascript:",
        r"onerror\s*=",
        r"onload\s*=",
        r"onclick\s*=",
        r"<iframe[^>]*>",
    ]
    
    # Log Collection
    LOG_RETENTION_DAYS: int = 30
    
    # Email Notification Settings (Optional)
    SMTP_HOST: Optional[str] = None
    SMTP_PORT: int = 587
    SMTP_USER: Optional[str] = None
    SMTP_PASSWORD: Optional[str] = None
    EMAIL_FROM: str = "siem@system.com"
    EMAIL_TO: str = "security@company.com"
    
    # Slack Notification Settings (Optional)
    SLACK_WEBHOOK_URL: Optional[str] = None
    
    # Webhook Notification Settings (Optional)
    WEBHOOK_URL: Optional[str] = None
    
    class Config:
        env_file = ".env"
        case_sensitive = True


settings = Settings()

