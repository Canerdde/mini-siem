"""
Main FastAPI application for Mini SIEM
"""
from fastapi import FastAPI, Depends, HTTPException, status, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import StreamingResponse
from sqlalchemy.orm import Session
from typing import List, Optional
import json
import csv
import io
from openpyxl import Workbook
from openpyxl.styles import Font, PatternFill, Alignment, Border, Side
from openpyxl.utils import get_column_letter
from app.database import get_db, engine, Base
from app.schemas import (
    LogCreate, LogResponse, AlertResponse, AlertUpdate,
    DetectionRuleCreate, DetectionRuleUpdate, DetectionRuleResponse,
    CorrelatedAttackResponse,
    PlaybookCreate, PlaybookUpdate, PlaybookResponse
)
from app.collector import collect_log
from app.alerts import get_alerts, get_alert, update_alert, recalculate_risk_scores, recalculate_risk_scores
from app.dashboard import get_dashboard_data, get_threat_statistics, get_timeline_data, get_attack_chains, get_mitre_statistics
from app.websocket_manager import manager
from app.config import settings
from app.models import DetectionRule, Playbook

# Create database tables
Base.metadata.create_all(bind=engine)

# Initialize FastAPI app
app = FastAPI(
    title=settings.PROJECT_NAME,
    version=settings.VERSION,
    description="Mini SIEM - Security Information and Event Management System"
)

# CORS middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # In production, specify allowed origins
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/")
def root():
    """Root endpoint"""
    return {
        "message": "Mini SIEM API",
        "version": settings.VERSION,
        "docs": "/docs"
    }


@app.get("/health")
def health():
    """Health check endpoint"""
    return {"status": "ok", "service": "mini-siem"}


@app.post(f"{settings.API_V1_PREFIX}/logs", response_model=LogResponse, status_code=status.HTTP_201_CREATED)
def ingest_log(log: LogCreate, db: Session = Depends(get_db)):
    """
    Ingest a log entry
    
    This endpoint:
    1. Receives log data
    2. Stores it in the database
    3. Triggers analysis and threat detection
    4. Creates alerts if threats are detected
    """
    try:
        created_log = collect_log(db, log)
        return created_log
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Error ingesting log: {str(e)}"
        )


@app.get(f"{settings.API_V1_PREFIX}/logs")
def get_logs(
    q: Optional[str] = None,
    source_ip: Optional[str] = None,
    method: Optional[str] = None,
    status_code: Optional[int] = None,
    event_type: Optional[str] = None,
    username: Optional[str] = None,
    date_from: Optional[str] = None,
    date_to: Optional[str] = None,
    page: int = 1,
    limit: int = 50,
    db: Session = Depends(get_db)
):
    """
    Search and filter logs with pagination
    
    Query parameters:
    - q: Full-text search (searches in IP, path, event_type, username)
    - source_ip: Filter by source IP
    - method: Filter by HTTP method (GET, POST, etc.)
    - status_code: Filter by status code
    - event_type: Filter by event type
    - username: Filter by username
    - date_from: Start date (ISO format: YYYY-MM-DD or YYYY-MM-DDTHH:MM:SS)
    - date_to: End date (ISO format)
    - page: Page number (default: 1)
    - limit: Results per page (default: 50)
    """
    from app.logs import search_logs
    return search_logs(
        db=db,
        q=q,
        source_ip=source_ip,
        method=method,
        status_code=status_code,
        event_type=event_type,
        username=username,
        date_from=date_from,
        date_to=date_to,
        page=page,
        limit=limit,
    )


@app.get(f"{settings.API_V1_PREFIX}/alerts", response_model=List[AlertResponse])
def list_alerts(
    skip: int = 0,
    limit: int = 100,
    status: str = None,
    severity: str = None,
    threat_type: str = None,
    db: Session = Depends(get_db)
):
    """
    Get alerts with optional filtering
    """
    from app.models import AlertStatus, AlertSeverity, ThreatType
    
    status_enum = None
    if status:
        try:
            status_enum = AlertStatus(status.lower())
        except ValueError:
            raise HTTPException(status_code=400, detail=f"Invalid status: {status}")
    
    severity_enum = None
    if severity:
        try:
            severity_enum = AlertSeverity(severity.lower())
        except ValueError:
            raise HTTPException(status_code=400, detail=f"Invalid severity: {severity}")
    
    threat_type_enum = None
    if threat_type:
        try:
            threat_type_enum = ThreatType(threat_type.lower())
        except ValueError:
            raise HTTPException(status_code=400, detail=f"Invalid threat_type: {threat_type}")
    
    alerts = get_alerts(
        db=db,
        skip=skip,
        limit=limit,
        status=status_enum,
        severity=severity_enum,
        threat_type=threat_type_enum
    )
    return alerts


@app.get(f"{settings.API_V1_PREFIX}/alerts/{{alert_id}}", response_model=AlertResponse)
def get_alert_by_id(alert_id: int, db: Session = Depends(get_db)):
    """
    Get a specific alert by ID
    """
    alert = get_alert(db, alert_id)
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    return alert


@app.patch(f"{settings.API_V1_PREFIX}/alerts/{{alert_id}}", response_model=AlertResponse)
def update_alert_by_id(alert_id: int, alert_update: AlertUpdate, db: Session = Depends(get_db)):
    """
    Update alert status
    """
    alert = update_alert(db, alert_id, alert_update)
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    return alert


@app.post(f"{settings.API_V1_PREFIX}/alerts/recalculate-risk-scores")
def recalculate_all_risk_scores_endpoint(db: Session = Depends(get_db)):
    """
    Recalculate risk scores for all existing alerts
    """
    updated_count = recalculate_risk_scores(db)
    return {
        "message": f"Risk scores recalculated for {updated_count} alerts",
        "updated_count": updated_count
    }


@app.get(f"{settings.API_V1_PREFIX}/dashboard")
def dashboard(db: Session = Depends(get_db)):
    """
    Get comprehensive dashboard statistics
    
    Returns:
        Dashboard data including:
        - Total logs and alerts
        - Severity and threat type distributions
        - Top source IPs
        - Recent alerts
        - 24-hour statistics
    """
    return get_dashboard_data(db)


@app.get(f"{settings.API_V1_PREFIX}/dashboard/threats")
def threat_statistics(db: Session = Depends(get_db)):
    """
    Get detailed threat statistics
    
    Returns:
        Threat statistics including:
        - Alerts by type
        - Alerts by severity
        - Recent alerts
    """
    return get_threat_statistics(db)


@app.get(f"{settings.API_V1_PREFIX}/dashboard/timeline")
def timeline_data(hours: int = 24, db: Session = Depends(get_db)):
    """
    Get timeline data for charts
    
    Args:
        hours: Number of hours to look back (default: 24)
        
    Returns:
        Timeline data with logs and alerts per hour
    """
    if hours < 1 or hours > 168:  # Max 1 week
        raise HTTPException(status_code=400, detail="Hours must be between 1 and 168")
    
    return get_timeline_data(db, hours=hours)


@app.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket):
    """
    WebSocket endpoint for real-time updates
    
    Clients can connect to receive:
    - NEW_ALERT: When a new alert is created
    - NEW_LOG: When a new log is ingested
    - DASHBOARD_UPDATE: When dashboard statistics change
    """
    await manager.connect(websocket)
    try:
        # Send initial connection confirmation
        await websocket.send_json({
            "event": "CONNECTED",
            "message": "WebSocket connection established",
            "connections": manager.get_connection_count()
        })
        
        # Keep connection alive and handle incoming messages
        while True:
            try:
                # Wait for any message (ping/pong or client messages)
                data = await websocket.receive_text()
                
                # Handle ping messages
                if data == "ping":
                    await websocket.send_json({"event": "pong"})
                else:
                    # Try to parse as JSON
                    try:
                        message = json.loads(data)
                        # Ensure message is a dict before using .get()
                        if isinstance(message, dict):
                            # Handle client messages if needed
                            if message.get("type") == "subscribe":
                                await websocket.send_json({
                                    "event": "SUBSCRIBED",
                                    "channels": message.get("channels", [])
                                })
                    except (json.JSONDecodeError, TypeError, AttributeError):
                        # Ignore invalid JSON or non-dict messages
                        pass
            except WebSocketDisconnect:
                break
    except WebSocketDisconnect:
        pass
    except Exception as e:
        print(f"WebSocket error: {e}")
    finally:
        manager.disconnect(websocket)


@app.get(f"{settings.API_V1_PREFIX}/ws/status")
def websocket_status():
    """
    Get WebSocket connection status
    
    Returns:
        Number of active WebSocket connections
    """
    return {
        "active_connections": manager.get_connection_count(),
        "status": "active"
    }


@app.get(f"{settings.API_V1_PREFIX}/logs/export")
def export_logs_csv(
    q: Optional[str] = None,
    source_ip: Optional[str] = None,
    method: Optional[str] = None,
    status_code: Optional[int] = None,
    event_type: Optional[str] = None,
    username: Optional[str] = None,
    date_from: Optional[str] = None,
    date_to: Optional[str] = None,
    db: Session = Depends(get_db)
):
    """
    Export logs to XLSX format with colors, formatting, and auto column widths
    
    Uses the same filters as /logs endpoint
    """
    from app.logs import search_logs
    from datetime import datetime
    
    # Get all matching logs (no pagination for export)
    result = search_logs(
        db=db,
        q=q,
        source_ip=source_ip,
        method=method,
        status_code=status_code,
        event_type=event_type,
        username=username,
        date_from=date_from,
        date_to=date_to,
        page=1,
        limit=10000,  # Large limit for export
    )
    
    logs = result["data"]
    
    # Create Excel workbook
    wb = Workbook()
    ws = wb.active
    ws.title = "SIEM Logs"
    
    # Define styles
    # Header style
    header_fill = PatternFill(start_color="1a1f3a", end_color="1a1f3a", fill_type="solid")
    header_font = Font(bold=True, color="FFFFFF", size=11)
    header_alignment = Alignment(horizontal="center", vertical="center", wrap_text=True)
    header_border = Border(
        bottom=Side(style="thin", color="FFFFFF")
    )
    
    # Status code colors
    status_colors = {
        200: "00AA00",  # Green
        300: "FFAA00",  # Yellow
        400: "FF8800",  # Orange
        500: "FF4444",  # Red
    }
    
    # Row background colors based on event type
    def get_row_color(event_type):
        if not event_type:
            return "FFFFFF"
        event_lower = event_type.lower()
        if "brute" in event_lower or "sql" in event_lower or "xss" in event_lower:
            return "FFE6E6"  # Light red
        elif "unauthorized" in event_lower or "malicious" in event_lower:
            return "FFF4E6"  # Light orange
        elif "suspicious" in event_lower:
            return "FFFCE6"  # Light yellow
        return "FFFFFF"  # White
    
    # Helper function to get status category
    def get_status_category(status_code):
        if not status_code:
            return "Unknown"
        if status_code >= 500:
            return "Server Error"
        elif status_code >= 400:
            return "Client Error"
        elif status_code >= 300:
            return "Redirect"
        elif status_code >= 200:
            return "Success"
        else:
            return "Informational"
    
    # Column headers
    headers = [
        "Log ID", "Timestamp", "Date", "Time", "Source IP", "Destination IP",
        "Method", "Request Path", "Status Code", "Status Category", "Username",
        "Event Type", "Protocol", "Source Port", "Destination Port",
        "User Agent", "Request Body", "Response Body"
    ]
    
    # Write headers
    for col_idx, header in enumerate(headers, start=1):
        cell = ws.cell(row=1, column=col_idx, value=header)
        cell.fill = header_fill
        cell.font = header_font
        cell.alignment = header_alignment
        cell.border = header_border
    
    # Column widths (optimized)
    column_widths = {
        'A': 10,   # Log ID
        'B': 20,   # Timestamp
        'C': 12,   # Date
        'D': 10,   # Time
        'E': 16,   # Source IP
        'F': 16,   # Destination IP
        'G': 10,   # Method
        'H': 50,   # Request Path
        'I': 12,   # Status Code
        'J': 15,   # Status Category
        'K': 15,   # Username
        'L': 18,   # Event Type
        'M': 10,   # Protocol
        'N': 12,   # Source Port
        'O': 15,   # Destination Port
        'P': 40,   # User Agent
        'Q': 60,   # Request Body
        'R': 60,   # Response Body
    }
    
    for col, width in column_widths.items():
        ws.column_dimensions[col].width = width
    
    # Freeze header row
    ws.freeze_panes = "A2"
    
    # Write data rows
    for row_idx, log in enumerate(logs, start=2):
        date_str = log.timestamp.strftime("%Y-%m-%d") if log.timestamp else ""
        time_str = log.timestamp.strftime("%H:%M:%S") if log.timestamp else ""
        timestamp = log.timestamp.strftime("%Y-%m-%d %H:%M:%S") if log.timestamp else ""
        
        row_data = [
            log.id or "",
            timestamp,
            date_str,
            time_str,
            log.source_ip or "",
            log.destination_ip or "",
            log.method or "",
            log.path or "",
            log.status_code or "",
            get_status_category(log.status_code),
            log.username or "",
            log.event_type or "",
            log.protocol or "",
            log.source_port or "",
            log.destination_port or "",
            log.user_agent or "",
            (log.request_body[:500] + "...") if log.request_body and len(log.request_body) > 500 else (log.request_body or ""),
            (log.response_body[:500] + "...") if log.response_body and len(log.response_body) > 500 else (log.response_body or ""),
        ]
        
        # Get row background color
        row_color = get_row_color(log.event_type)
        row_fill = PatternFill(start_color=row_color, end_color=row_color, fill_type="solid")
        
        for col_idx, value in enumerate(row_data, start=1):
            cell = ws.cell(row=row_idx, column=col_idx, value=value)
            
            # Apply row background color
            cell.fill = row_fill
            
            # Status Code column (I = 9) - colored and bold
            if col_idx == 9 and log.status_code:
                status_code = log.status_code
                status_color = "CCCCCC"  # Default gray
                if status_code >= 500:
                    status_color = status_colors[500]
                elif status_code >= 400:
                    status_color = status_colors[400]
                elif status_code >= 300:
                    status_color = status_colors[300]
                elif status_code >= 200:
                    status_color = status_colors[200]
                
                cell.font = Font(bold=True, color=status_color, size=11)
            
            # Text wrapping for long columns
            if col_idx in [8, 16, 17, 18]:  # Path, User Agent, Request/Response Body
                cell.alignment = Alignment(wrap_text=True, vertical="top")
    
    # Save to BytesIO
    output = io.BytesIO()
    wb.save(output)
    output.seek(0)
    
    # Generate filename
    filename = f"siem_logs_export_{datetime.now().strftime('%Y%m%d_%H%M%S')}.xlsx"
    
    return StreamingResponse(
        iter([output.getvalue()]),
        media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        headers={
            "Content-Disposition": f"attachment; filename={filename}",
            "Content-Type": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
        }
    )


# ============================================================================
# Detection Rules API Endpoints
# ============================================================================

@app.get(f"{settings.API_V1_PREFIX}/rules", response_model=List[DetectionRuleResponse])
def get_rules(
    enabled: Optional[bool] = None,
    skip: int = 0,
    limit: int = 100,
    db: Session = Depends(get_db)
):
    """
    Get all detection rules
    """
    query = db.query(DetectionRule)
    
    if enabled is not None:
        query = query.filter(DetectionRule.enabled == enabled)
    
    rules = query.order_by(DetectionRule.created_at.desc()).offset(skip).limit(limit).all()
    return rules


@app.get(f"{settings.API_V1_PREFIX}/rules/{{rule_id}}", response_model=DetectionRuleResponse)
def get_rule(rule_id: int, db: Session = Depends(get_db)):
    """
    Get a specific detection rule
    """
    rule = db.query(DetectionRule).filter(DetectionRule.id == rule_id).first()
    if not rule:
        raise HTTPException(status_code=404, detail="Rule not found")
    return rule


@app.post(f"{settings.API_V1_PREFIX}/rules", response_model=DetectionRuleResponse, status_code=status.HTTP_201_CREATED)
def create_rule(rule: DetectionRuleCreate, db: Session = Depends(get_db)):
    """
    Create a new detection rule
    """
    # Validate pattern JSON
    try:
        pattern_dict = json.loads(rule.pattern)
        required_fields = ["field", "condition", "time_window"]
        for field in required_fields:
            if field not in pattern_dict:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail=f"Pattern must contain '{field}' field"
                )
    except json.JSONDecodeError:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Pattern must be valid JSON"
        )
    
    # Check if rule name already exists
    existing = db.query(DetectionRule).filter(DetectionRule.name == rule.name).first()
    if existing:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Rule with this name already exists"
        )
    
    # Create rule
    db_rule = DetectionRule(
        name=rule.name,
        description=rule.description,
        pattern=rule.pattern,
        threat_type=rule.threat_type,
        severity=rule.severity,
        enabled=rule.enabled
    )
    
    db.add(db_rule)
    db.commit()
    db.refresh(db_rule)
    
    return db_rule


@app.patch(f"{settings.API_V1_PREFIX}/rules/{{rule_id}}", response_model=DetectionRuleResponse)
def update_rule(rule_id: int, rule_update: DetectionRuleUpdate, db: Session = Depends(get_db)):
    """
    Update a detection rule
    """
    rule = db.query(DetectionRule).filter(DetectionRule.id == rule_id).first()
    if not rule:
        raise HTTPException(status_code=404, detail="Rule not found")
    
    # Validate pattern JSON if provided
    if rule_update.pattern:
        try:
            pattern_dict = json.loads(rule_update.pattern)
            required_fields = ["field", "condition", "time_window"]
            for field in required_fields:
                if field not in pattern_dict:
                    raise HTTPException(
                        status_code=status.HTTP_400_BAD_REQUEST,
                        detail=f"Pattern must contain '{field}' field"
                    )
        except json.JSONDecodeError:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Pattern must be valid JSON"
            )
    
    # Update fields
    if rule_update.name is not None:
        # Check if new name conflicts with existing rule
        existing = db.query(DetectionRule).filter(
            DetectionRule.name == rule_update.name,
            DetectionRule.id != rule_id
        ).first()
        if existing:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Rule with this name already exists"
            )
        rule.name = rule_update.name
    
    if rule_update.description is not None:
        rule.description = rule_update.description
    if rule_update.pattern is not None:
        rule.pattern = rule_update.pattern
    if rule_update.threat_type is not None:
        rule.threat_type = rule_update.threat_type
    if rule_update.severity is not None:
        rule.severity = rule_update.severity
    if rule_update.enabled is not None:
        rule.enabled = rule_update.enabled
    
    db.commit()
    db.refresh(rule)
    
    return rule


@app.delete(f"{settings.API_V1_PREFIX}/rules/{{rule_id}}", status_code=status.HTTP_204_NO_CONTENT)
def delete_rule(rule_id: int, db: Session = Depends(get_db)):
    """
    Delete a detection rule
    """
    rule = db.query(DetectionRule).filter(DetectionRule.id == rule_id).first()
    if not rule:
        raise HTTPException(status_code=404, detail="Rule not found")
    
    db.delete(rule)
    db.commit()
    
    return None


# ============================================================================
# Correlated Attacks API Endpoints
# ============================================================================

@app.get(f"{settings.API_V1_PREFIX}/attack-chains", response_model=List[CorrelatedAttackResponse])
def get_attack_chains_endpoint(
    limit: int = 10,
    source_ip: Optional[str] = None,
    db: Session = Depends(get_db)
):
    """
    Get recent correlated attack chains
    
    Args:
        limit: Maximum number of attack chains to return
        source_ip: Optional filter by source IP
        
    Returns:
        List of correlated attack chains
    """
    from app.correlation_engine import get_correlated_attacks
    return get_correlated_attacks(db, limit=limit, source_ip=source_ip)


@app.get(f"{settings.API_V1_PREFIX}/attack-chains/{{attack_id}}", response_model=CorrelatedAttackResponse)
def get_attack_chain(attack_id: int, db: Session = Depends(get_db)):
    """
    Get a specific correlated attack chain
    
    Args:
        attack_id: Correlated attack ID
        
    Returns:
        CorrelatedAttack object
    """
    from app.models import CorrelatedAttack
    attack = db.query(CorrelatedAttack).filter(CorrelatedAttack.id == attack_id).first()
    if not attack:
        raise HTTPException(status_code=404, detail="Attack chain not found")
    return attack


@app.get(f"{settings.API_V1_PREFIX}/mitre/statistics")
def mitre_statistics(db: Session = Depends(get_db)):
    """
    Get MITRE ATT&CK statistics
    
    Returns:
        MITRE statistics including:
        - Techniques with alert counts
        - Tactic distribution
        - Total MITRE-mapped alerts
    """
    return get_mitre_statistics(db)


# ============================================================================
# SOAR Playbook API Endpoints
# ============================================================================

@app.get(f"{settings.API_V1_PREFIX}/playbooks", response_model=List[PlaybookResponse])
def get_playbooks(
    enabled: Optional[bool] = None,
    trigger: Optional[str] = None,
    db: Session = Depends(get_db)
):
    """
    Get all playbooks
    
    Args:
        enabled: Filter by enabled status
        trigger: Filter by threat type trigger
        
    Returns:
        List of playbooks
    """
    query = db.query(Playbook)
    
    if enabled is not None:
        query = query.filter(Playbook.enabled == enabled)
    
    if trigger:
        query = query.filter(Playbook.trigger == trigger)
    
    playbooks = query.order_by(Playbook.created_at.desc()).all()
    return playbooks


@app.get(f"{settings.API_V1_PREFIX}/playbooks/{{playbook_id}}", response_model=PlaybookResponse)
def get_playbook(playbook_id: int, db: Session = Depends(get_db)):
    """
    Get a specific playbook
    
    Args:
        playbook_id: Playbook ID
        
    Returns:
        Playbook object
    """
    playbook = db.query(Playbook).filter(Playbook.id == playbook_id).first()
    if not playbook:
        raise HTTPException(status_code=404, detail="Playbook not found")
    return playbook


@app.post(f"{settings.API_V1_PREFIX}/playbooks", response_model=PlaybookResponse, status_code=status.HTTP_201_CREATED)
def create_playbook(playbook: PlaybookCreate, db: Session = Depends(get_db)):
    """
    Create a new playbook
    
    Args:
        playbook: Playbook data
        
    Returns:
        Created playbook
    """
    # Validate action_config if provided
    if playbook.action_config:
        try:
            json.loads(playbook.action_config)
        except json.JSONDecodeError:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="action_config must be valid JSON"
            )
    
    # Check if name already exists
    existing = db.query(Playbook).filter(Playbook.name == playbook.name).first()
    if existing:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Playbook with this name already exists"
        )
    
    db_playbook = Playbook(**playbook.model_dump())
    db.add(db_playbook)
    db.commit()
    db.refresh(db_playbook)
    
    return db_playbook


@app.patch(f"{settings.API_V1_PREFIX}/playbooks/{{playbook_id}}", response_model=PlaybookResponse)
def update_playbook(playbook_id: int, playbook_update: PlaybookUpdate, db: Session = Depends(get_db)):
    """
    Update a playbook
    
    Args:
        playbook_id: Playbook ID
        playbook_update: Updated playbook data
        
    Returns:
        Updated playbook
    """
    playbook = db.query(Playbook).filter(Playbook.id == playbook_id).first()
    if not playbook:
        raise HTTPException(status_code=404, detail="Playbook not found")
    
    # Validate action_config if provided
    if playbook_update.action_config is not None:
        try:
            json.loads(playbook_update.action_config)
        except json.JSONDecodeError:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="action_config must be valid JSON"
            )
    
    # Update fields
    if playbook_update.name is not None:
        # Check if new name conflicts with existing playbook
        existing = db.query(Playbook).filter(
            Playbook.name == playbook_update.name,
            Playbook.id != playbook_id
        ).first()
        if existing:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Playbook with this name already exists"
            )
        playbook.name = playbook_update.name
    
    if playbook_update.description is not None:
        playbook.description = playbook_update.description
    if playbook_update.trigger is not None:
        playbook.trigger = playbook_update.trigger
    if playbook_update.severity is not None:
        playbook.severity = playbook_update.severity
    if playbook_update.action is not None:
        playbook.action = playbook_update.action
    if playbook_update.action_config is not None:
        playbook.action_config = playbook_update.action_config
    if playbook_update.enabled is not None:
        playbook.enabled = playbook_update.enabled
    
    db.commit()
    db.refresh(playbook)
    
    return playbook


@app.delete(f"{settings.API_V1_PREFIX}/playbooks/{{playbook_id}}", status_code=status.HTTP_204_NO_CONTENT)
def delete_playbook(playbook_id: int, db: Session = Depends(get_db)):
    """
    Delete a playbook
    
    Args:
        playbook_id: Playbook ID
    """
    playbook = db.query(Playbook).filter(Playbook.id == playbook_id).first()
    if not playbook:
        raise HTTPException(status_code=404, detail="Playbook not found")
    
    db.delete(playbook)
    db.commit()
    
    return None

