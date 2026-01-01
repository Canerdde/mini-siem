"""
Log Collection Module for Mini SIEM
Collects logs and stores them in the database
"""
from sqlalchemy.orm import Session
from datetime import datetime
from app.models import Log
from app.schemas import LogCreate, LogResponse
from app.analyzer import analyze_log
from app.websocket_manager import manager


def collect_log(db: Session, log_data: LogCreate) -> Log:
    """
    Logu alır, DB'ye yazar ve analiz sürecini başlatır
    
    Args:
        db: Database session
        log_data: Log data to be collected
        
    Returns:
        Created Log object
    """
    # Create log entry
    log = Log(
        timestamp=log_data.timestamp or datetime.utcnow(),
        source_ip=log_data.source_ip,
        destination_ip=log_data.destination_ip,
        source_port=log_data.source_port,
        destination_port=log_data.destination_port,
        protocol=log_data.protocol,
        method=log_data.method,
        path=log_data.path,
        status_code=log_data.status_code,
        user_agent=log_data.user_agent,
        request_body=log_data.request_body,
        response_body=log_data.response_body,
        username=log_data.username,
        event_type=log_data.event_type,
        raw_log=log_data.raw_log
    )
    
    # Save to database
    db.add(log)
    db.commit()
    db.refresh(log)
    
    # 🔥 Real-time WebSocket broadcast for new log (fire and forget)
    try:
        import asyncio
        log_data = {
            "id": log.id,
            "source_ip": log.source_ip,
            "destination_ip": log.destination_ip,
            "source_port": log.source_port,
            "destination_port": log.destination_port,
            "protocol": log.protocol,
            "method": log.method,
            "path": log.path,
            "status_code": log.status_code,
            "user_agent": log.user_agent,
            "username": log.username,
            "event_type": log.event_type,
            "timestamp": log.timestamp.isoformat() if log.timestamp else None,
            "created_at": log.created_at.isoformat() if log.created_at else None,
        }
        print(f"[Collector] Broadcasting log via WebSocket: Log ID {log.id}")
        # Use asyncio to run async function from sync context
        try:
            loop = asyncio.get_event_loop()
            if loop.is_running():
                # If loop is running, create a task
                asyncio.create_task(manager.broadcast_log(log_data))
            else:
                # If no loop is running, run it
                loop.run_until_complete(manager.broadcast_log(log_data))
        except RuntimeError:
            # If no event loop exists, create a new one
            asyncio.run(manager.broadcast_log(log_data))
    except Exception as e:
        # Log error but don't fail log collection
        print(f"[Collector] Error broadcasting log via WebSocket: {e}")
        import traceback
        traceback.print_exc()
    
    # Start analysis process (async-like, but synchronous for now)
    # This triggers the detection pipeline
    analyze_log(log, db)
    
    return log


def collect_logs_batch(db: Session, logs_data: list[LogCreate]) -> list[Log]:
    """
    Batch log collection for multiple logs
    
    Args:
        db: Database session
        logs_data: List of log data to be collected
        
    Returns:
        List of created Log objects
    """
    logs = []
    for log_data in logs_data:
        log = collect_log(db, log_data)
        logs.append(log)
    
    return logs

