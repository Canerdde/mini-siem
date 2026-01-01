"""
MITRE ATT&CK Framework Mapper
Maps threat types to MITRE ATT&CK techniques
"""
from typing import Optional, Dict
from app.models import ThreatType


# MITRE ATT&CK Technique Mapping
MITRE_MAP: Dict[str, Dict[str, str]] = {
    ThreatType.BRUTE_FORCE.value: {
        "id": "T1110",
        "name": "Brute Force",
        "tactic": "Credential Access",
        "description": "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained."
    },
    ThreatType.SQL_INJECTION.value: {
        "id": "T1190",
        "name": "Exploit Public-Facing Application",
        "tactic": "Initial Access",
        "description": "Adversaries may exploit software vulnerabilities in public-facing web applications to gain initial access to systems."
    },
    ThreatType.XSS.value: {
        "id": "T1059.007",
        "name": "JavaScript",
        "tactic": "Execution",
        "description": "Adversaries may abuse JavaScript execution to execute malicious payloads and evade detection."
    },
    ThreatType.UNAUTHORIZED_ACCESS.value: {
        "id": "T1078",
        "name": "Valid Accounts",
        "tactic": "Initial Access",
        "description": "Adversaries may obtain and abuse credentials of existing accounts as a means of gaining Initial Access, Persistence, Privilege Escalation, or Defense Evasion."
    },
    ThreatType.SUSPICIOUS_IP.value: {
        "id": "T1071",
        "name": "Application Layer Protocol",
        "tactic": "Command and Control",
        "description": "Adversaries may communicate using application layer protocols to avoid detection/network filtering by blending in with existing traffic."
    },
    ThreatType.MALICIOUS_PAYLOAD.value: {
        "id": "T1059",
        "name": "Command and Scripting Interpreter",
        "tactic": "Execution",
        "description": "Adversaries may abuse command and script interpreters to execute commands, scripts, or binaries."
    },
    ThreatType.RATE_LIMIT_EXCEEDED.value: {
        "id": "T1499",
        "name": "Endpoint Denial of Service",
        "tactic": "Impact",
        "description": "Adversaries may perform Endpoint Denial of Service (DoS) attacks to degrade or block the availability of services to users."
    },
    ThreatType.UNKNOWN.value: {
        "id": "T1003",
        "name": "OS Credential Dumping",
        "tactic": "Credential Access",
        "description": "Adversaries may attempt to dump credentials to obtain account login and credential information."
    }
}


def map_mitre_technique(threat_type: ThreatType) -> Optional[Dict[str, str]]:
    """
    Map threat type to MITRE ATT&CK technique
    
    Args:
        threat_type: ThreatType enum value
        
    Returns:
        Dictionary with MITRE technique info, or None if not found
    """
    if not threat_type:
        return None
    
    threat_type_str = threat_type.value if hasattr(threat_type, 'value') else str(threat_type)
    return MITRE_MAP.get(threat_type_str)


def get_mitre_technique_id(threat_type: ThreatType) -> Optional[str]:
    """
    Get MITRE technique ID for a threat type
    
    Args:
        threat_type: ThreatType enum value
        
    Returns:
        MITRE technique ID (e.g., "T1110") or None
    """
    mitre_info = map_mitre_technique(threat_type)
    return mitre_info.get("id") if mitre_info else None


def get_mitre_technique_name(threat_type: ThreatType) -> Optional[str]:
    """
    Get MITRE technique name for a threat type
    
    Args:
        threat_type: ThreatType enum value
        
    Returns:
        MITRE technique name or None
    """
    mitre_info = map_mitre_technique(threat_type)
    return mitre_info.get("name") if mitre_info else None


def get_mitre_tactic(threat_type: ThreatType) -> Optional[str]:
    """
    Get MITRE tactic for a threat type
    
    Args:
        threat_type: ThreatType enum value
        
    Returns:
        MITRE tactic name or None
    """
    mitre_info = map_mitre_technique(threat_type)
    return mitre_info.get("tactic") if mitre_info else None

