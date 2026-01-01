"""
Tests for threat detection module
"""
import pytest
from app.detector import ThreatDetector
from app.models import ThreatType, AlertSeverity


class TestThreatDetector:
    """Test suite for ThreatDetector"""
    
    @pytest.fixture
    def detector(self):
        """Create a fresh detector instance for each test"""
        return ThreatDetector()
    
    def test_sql_injection_detection(self, detector):
        """Test SQL injection detection"""
        # Test SQL injection in request body
        log_data = {
            'request_body': "SELECT * FROM users WHERE id = 1 OR '1'='1'",
            'path': '/api/users',
            'source_ip': '192.168.1.100'
        }
        
        result = detector.detect(log_data)
        assert result.threat_detected is True
        assert result.threat_type == ThreatType.SQL_INJECTION
        assert result.severity == AlertSeverity.HIGH
        assert result.confidence >= 0.8
    
    def test_xss_detection(self, detector):
        """Test XSS detection"""
        # Test XSS in path
        log_data = {
            'path': '/search?q=<script>alert("XSS")</script>',
            'source_ip': '192.168.1.100'
        }
        
        result = detector.detect(log_data)
        assert result.threat_detected is True
        assert result.threat_type == ThreatType.XSS
        assert result.severity == AlertSeverity.HIGH
    
    def test_brute_force_detection(self, detector):
        """Test brute force detection"""
        source_ip = '192.168.1.200'
        
        # Simulate multiple failed login attempts
        for i in range(6):
            log_data = {
                'event_type': 'login',
                'source_ip': source_ip,
                'status_code': 401,
                'username': 'admin'
            }
            result = detector.detect(log_data)
        
        # The 6th attempt should trigger an alert
        assert result.threat_detected is True
        assert result.threat_type == ThreatType.BRUTE_FORCE
        assert result.severity in [AlertSeverity.HIGH, AlertSeverity.CRITICAL]
    
    def test_suspicious_ip_detection(self, detector):
        """Test suspicious IP detection"""
        source_ip = '192.168.1.300'
        
        # Simulate many requests from same IP
        for i in range(15):
            log_data = {
                'source_ip': source_ip,
                'path': '/api/endpoint',
                'status_code': 200
            }
            result = detector.detect(log_data)
        
        # Should detect suspicious activity
        assert result.threat_detected is True
        assert result.threat_type == ThreatType.SUSPICIOUS_IP
    
    def test_unauthorized_access_detection(self, detector):
        """Test unauthorized access detection"""
        # Test access to sensitive path
        log_data = {
            'path': '/admin/users',
            'status_code': 403,
            'source_ip': '192.168.1.100'
        }
        
        result = detector.detect(log_data)
        assert result.threat_detected is True
        assert result.threat_type == ThreatType.UNAUTHORIZED_ACCESS
        assert result.severity == AlertSeverity.HIGH
    
    def test_malicious_payload_detection(self, detector):
        """Test malicious payload detection"""
        # Test path traversal
        log_data = {
            'path': '/api/../../etc/passwd',
            'source_ip': '192.168.1.100'
        }
        
        result = detector.detect(log_data)
        assert result.threat_detected is True
        assert result.threat_type == ThreatType.MALICIOUS_PAYLOAD
    
    def test_no_threat_detection(self, detector):
        """Test normal log entry (no threat)"""
        log_data = {
            'source_ip': '192.168.1.100',
            'path': '/api/public',
            'status_code': 200,
            'method': 'GET'
        }
        
        result = detector.detect(log_data)
        assert result.threat_detected is False
        assert result.confidence == 0.0
    
    def test_multiple_threats_priority(self, detector):
        """Test that highest severity threat is returned"""
        log_data = {
            'request_body': "SELECT * FROM users WHERE id = 1 OR '1'='1'",
            'path': '<script>alert("XSS")</script>',
            'source_ip': '192.168.1.100',
            'status_code': 403
        }
        
        result = detector.detect(log_data)
        # Should detect one of the threats (SQL injection or XSS)
        assert result.threat_detected is True
        assert result.threat_type in [ThreatType.SQL_INJECTION, ThreatType.XSS]
    
    def test_reset_tracking(self, detector):
        """Test reset tracking functionality"""
        source_ip = '192.168.1.200'
        
        # Generate some tracking data
        for i in range(3):
            log_data = {
                'event_type': 'login',
                'source_ip': source_ip,
                'status_code': 401
            }
            detector.detect(log_data)
        
        # Reset tracking for this IP
        detector.reset_tracking(ip=source_ip)
        
        # Should not have accumulated attempts
        log_data = {
            'event_type': 'login',
            'source_ip': source_ip,
            'status_code': 401
        }
        result = detector.detect(log_data)
        # Should not trigger brute force yet
        assert result.threat_detected is False or result.threat_type != ThreatType.BRUTE_FORCE

