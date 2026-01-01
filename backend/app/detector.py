"""
Threat Detection Module for Mini SIEM
Detects various security threats in log data
"""
import re
import time
from typing import Dict, List, Optional, Tuple
from datetime import datetime, timedelta
from collections import defaultdict
from app.schemas import DetectionResult
from app.models import ThreatType, AlertSeverity
from app.config import settings


class ThreatDetector:
    """
    Main threat detection class
    """
    
    def __init__(self):
        self.sql_injection_patterns = [
            re.compile(pattern, re.IGNORECASE) for pattern in settings.SQL_INJECTION_PATTERNS
        ]
        self.xss_patterns = [
            re.compile(pattern, re.IGNORECASE) for pattern in settings.XSS_PATTERNS
        ]
        
        # In-memory tracking for brute force detection
        self.failed_login_attempts: Dict[str, List[float]] = defaultdict(list)
        self.ip_request_counts: Dict[str, List[float]] = defaultdict(list)
        
        # Cleanup old entries periodically
        self.last_cleanup = time.time()
        self.cleanup_interval = 3600  # 1 hour
    
    def detect(self, log_data: Dict) -> DetectionResult:
        """
        Main detection method - analyzes log data for threats
        
        Args:
            log_data: Dictionary containing log information
            
        Returns:
            DetectionResult with threat information
        """
        # Cleanup old tracking data periodically
        self._cleanup_old_entries()
        
        # Run all detection methods
        detections = []
        
        # SQL Injection detection
        sql_result = self._detect_sql_injection(log_data)
        if sql_result:
            detections.append(sql_result)
        
        # XSS detection
        xss_result = self._detect_xss(log_data)
        if xss_result:
            detections.append(xss_result)
        
        # Brute force detection
        brute_force_result = self._detect_brute_force(log_data)
        if brute_force_result:
            detections.append(brute_force_result)
        
        # Suspicious IP detection
        suspicious_ip_result = self._detect_suspicious_ip(log_data)
        if suspicious_ip_result:
            detections.append(suspicious_ip_result)
        
        # Unauthorized access detection
        unauthorized_result = self._detect_unauthorized_access(log_data)
        if unauthorized_result:
            detections.append(unauthorized_result)
        
        # Malicious payload detection
        payload_result = self._detect_malicious_payload(log_data)
        if payload_result:
            detections.append(payload_result)
        
        # Return the highest severity detection
        if detections:
            # Sort by severity (critical > high > medium > low)
            severity_order = {
                AlertSeverity.CRITICAL: 4,
                AlertSeverity.HIGH: 3,
                AlertSeverity.MEDIUM: 2,
                AlertSeverity.LOW: 1
            }
            detections.sort(key=lambda x: severity_order.get(x.severity, 0), reverse=True)
            return detections[0]
        
        return DetectionResult(
            threat_detected=False,
            confidence=0.0
        )
    
    def _detect_sql_injection(self, log_data: Dict) -> Optional[DetectionResult]:
        """
        Detect SQL injection attempts in request data
        """
        # Check request body, path, and query parameters
        search_fields = [
            log_data.get('request_body', ''),
            log_data.get('path', ''),
            log_data.get('raw_log', '')
        ]
        
        combined_text = ' '.join(str(field) for field in search_fields if field)
        
        for pattern in self.sql_injection_patterns:
            matches = pattern.findall(combined_text)
            if matches:
                return DetectionResult(
                    threat_detected=True,
                    threat_type=ThreatType.SQL_INJECTION,
                    severity=AlertSeverity.HIGH,
                    confidence=0.9,
                    description=f"SQL injection pattern detected: {matches[0] if isinstance(matches[0], str) else 'pattern matched'}",
                    matched_pattern=pattern.pattern,
                    metadata={
                        'matches': matches[:5],  # First 5 matches
                        'field': 'request_body' if log_data.get('request_body') else 'path'
                    }
                )
        
        return None
    
    def _detect_xss(self, log_data: Dict) -> Optional[DetectionResult]:
        """
        Detect XSS (Cross-Site Scripting) attempts
        """
        search_fields = [
            log_data.get('request_body', ''),
            log_data.get('path', ''),
            log_data.get('user_agent', ''),
            log_data.get('raw_log', '')
        ]
        
        combined_text = ' '.join(str(field) for field in search_fields if field)
        
        for pattern in self.xss_patterns:
            matches = pattern.findall(combined_text)
            if matches:
                return DetectionResult(
                    threat_detected=True,
                    threat_type=ThreatType.XSS,
                    severity=AlertSeverity.HIGH,
                    confidence=0.85,
                    description=f"XSS pattern detected: {matches[0] if isinstance(matches[0], str) else 'pattern matched'}",
                    matched_pattern=pattern.pattern,
                    metadata={
                        'matches': matches[:5],
                        'field': 'request_body' if log_data.get('request_body') else 'path'
                    }
                )
        
        return None
    
    def _detect_brute_force(self, log_data: Dict) -> Optional[DetectionResult]:
        """
        Detect brute force login attempts
        """
        event_type = log_data.get('event_type', '').lower()
        source_ip = log_data.get('source_ip')
        username = log_data.get('username')
        status_code = log_data.get('status_code')
        
        # Check for failed login attempts
        if event_type in ['login', 'authentication'] and status_code in [401, 403]:
            if source_ip:
                current_time = time.time()
                self.failed_login_attempts[source_ip].append(current_time)
                
                # Count attempts in the time window
                window_start = current_time - settings.BRUTE_FORCE_WINDOW
                recent_attempts = [
                    attempt for attempt in self.failed_login_attempts[source_ip]
                    if attempt >= window_start
                ]
                self.failed_login_attempts[source_ip] = recent_attempts
                
                attempt_count = len(recent_attempts)
                
                if attempt_count >= settings.FAILED_LOGIN_THRESHOLD:
                    confidence = min(0.95, 0.6 + (attempt_count - settings.FAILED_LOGIN_THRESHOLD) * 0.1)
                    severity = AlertSeverity.CRITICAL if attempt_count >= 10 else AlertSeverity.HIGH
                    
                    return DetectionResult(
                        threat_detected=True,
                        threat_type=ThreatType.BRUTE_FORCE,
                        severity=severity,
                        confidence=confidence,
                        description=f"Brute force attack detected: {attempt_count} failed login attempts from {source_ip} in {settings.BRUTE_FORCE_WINDOW} seconds",
                        metadata={
                            'attempt_count': attempt_count,
                            'time_window': settings.BRUTE_FORCE_WINDOW,
                            'username': username
                        }
                    )
        
        return None
    
    def _detect_suspicious_ip(self, log_data: Dict) -> Optional[DetectionResult]:
        """
        Detect suspicious activity from an IP address
        """
        source_ip = log_data.get('source_ip')
        if not source_ip:
            return None
        
        current_time = time.time()
        self.ip_request_counts[source_ip].append(current_time)
        
        # Count requests in the time window (5 minutes)
        window_start = current_time - 300  # 5 minutes
        recent_requests = [
            req_time for req_time in self.ip_request_counts[source_ip]
            if req_time >= window_start
        ]
        self.ip_request_counts[source_ip] = recent_requests
        
        request_count = len(recent_requests)
        
        if request_count >= settings.SUSPICIOUS_IP_THRESHOLD:
            # Check for multiple error status codes
            status_code = log_data.get('status_code', 0)
            error_codes = [400, 401, 403, 404, 500]
            
            confidence = min(0.9, 0.5 + (request_count - settings.SUSPICIOUS_IP_THRESHOLD) * 0.05)
            severity = AlertSeverity.MEDIUM
            
            if request_count >= 50:
                severity = AlertSeverity.HIGH
                confidence = 0.95
            
            if status_code in error_codes:
                confidence += 0.1
            
            return DetectionResult(
                threat_detected=True,
                threat_type=ThreatType.SUSPICIOUS_IP,
                severity=severity,
                confidence=min(1.0, confidence),
                description=f"Suspicious activity detected: {request_count} requests from {source_ip} in 5 minutes",
                metadata={
                    'request_count': request_count,
                    'time_window': 300,
                    'status_code': status_code
                }
            )
        
        return None
    
    def _detect_unauthorized_access(self, log_data: Dict) -> Optional[DetectionResult]:
        """
        Detect unauthorized access attempts
        """
        status_code = log_data.get('status_code')
        path = log_data.get('path', '').lower()
        
        # Check for 401/403 status codes
        if status_code in [401, 403]:
            # Check if accessing sensitive paths
            sensitive_paths = ['/admin', '/api/admin', '/config', '/.env', '/wp-admin']
            is_sensitive = any(sensitive in path for sensitive in sensitive_paths)
            
            if is_sensitive:
                return DetectionResult(
                    threat_detected=True,
                    threat_type=ThreatType.UNAUTHORIZED_ACCESS,
                    severity=AlertSeverity.HIGH,
                    confidence=0.8,
                    description=f"Unauthorized access attempt to sensitive path: {path}",
                    metadata={
                        'status_code': status_code,
                        'path': path
                    }
                )
            else:
                return DetectionResult(
                    threat_detected=True,
                    threat_type=ThreatType.UNAUTHORIZED_ACCESS,
                    severity=AlertSeverity.MEDIUM,
                    confidence=0.6,
                    description=f"Unauthorized access attempt (HTTP {status_code})",
                    metadata={
                        'status_code': status_code,
                        'path': path
                    }
                )
        
        return None
    
    def _detect_malicious_payload(self, log_data: Dict) -> Optional[DetectionResult]:
        """
        Detect malicious payloads in requests
        """
        request_body = log_data.get('request_body', '')
        path = log_data.get('path', '')
        user_agent = log_data.get('user_agent', '')
        
        combined_text = ' '.join([str(request_body), str(path), str(user_agent)])
        
        # Common malicious payload patterns
        malicious_patterns = [
            (r'\.\./', 'Path traversal'),
            (r'cmd\.exe|/bin/sh|/bin/bash', 'Command injection'),
            (r'eval\(|exec\(|system\(', 'Code execution'),
            (r'base64_decode|base64_encode', 'Obfuscation attempt'),
            (r'<iframe.*src.*javascript', 'Malicious iframe'),
            (r'phpinfo\(|phpversion\(', 'Information disclosure'),
        ]
        
        for pattern, description in malicious_patterns:
            if re.search(pattern, combined_text, re.IGNORECASE):
                return DetectionResult(
                    threat_detected=True,
                    threat_type=ThreatType.MALICIOUS_PAYLOAD,
                    severity=AlertSeverity.HIGH,
                    confidence=0.75,
                    description=f"Malicious payload detected: {description}",
                    matched_pattern=pattern,
                    metadata={
                        'pattern_type': description,
                        'field': 'request_body' if request_body else 'path'
                    }
                )
        
        return None
    
    def _cleanup_old_entries(self):
        """
        Cleanup old tracking entries to prevent memory leaks
        """
        current_time = time.time()
        if current_time - self.last_cleanup < self.cleanup_interval:
            return
        
        cutoff_time = current_time - 3600  # Remove entries older than 1 hour
        
        # Cleanup failed login attempts
        for ip in list(self.failed_login_attempts.keys()):
            self.failed_login_attempts[ip] = [
                attempt for attempt in self.failed_login_attempts[ip]
                if attempt >= cutoff_time
            ]
            if not self.failed_login_attempts[ip]:
                del self.failed_login_attempts[ip]
        
        # Cleanup IP request counts
        for ip in list(self.ip_request_counts.keys()):
            self.ip_request_counts[ip] = [
                req_time for req_time in self.ip_request_counts[ip]
                if req_time >= cutoff_time
            ]
            if not self.ip_request_counts[ip]:
                del self.ip_request_counts[ip]
        
        self.last_cleanup = current_time
    
    def reset_tracking(self, ip: Optional[str] = None):
        """
        Reset tracking data for an IP or all IPs
        
        Args:
            ip: Specific IP to reset, or None to reset all
        """
        if ip:
            self.failed_login_attempts.pop(ip, None)
            self.ip_request_counts.pop(ip, None)
        else:
            self.failed_login_attempts.clear()
            self.ip_request_counts.clear()


# Global detector instance
detector = ThreatDetector()

