"""
Log Search and Filtering Module for Mini SIEM
"""
from sqlalchemy.orm import Session
from sqlalchemy import or_, and_, func
from datetime import datetime
from typing import Optional, Dict, List
from app.models import Log


def search_logs(
    db: Session,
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
) -> Dict:
    """
    Search and filter logs with pagination
    
    Args:
        db: Database session
        q: Full-text search query (searches in IP, path, event_type, username)
        source_ip: Filter by source IP
        method: Filter by HTTP method
        status_code: Filter by status code
        event_type: Filter by event type
        username: Filter by username
        date_from: Start date (ISO format)
        date_to: End date (ISO format)
        page: Page number (1-based)
        limit: Number of results per page
        
    Returns:
        Dictionary with total, page, limit, and data
    """
    query = db.query(Log)
    
    # Full-text search
    if q:
        search_term = f"%{q}%"
        query = query.filter(
            or_(
                Log.source_ip.ilike(search_term),
                Log.path.ilike(search_term),
                Log.event_type.ilike(search_term),
                Log.username.ilike(search_term),
                Log.user_agent.ilike(search_term),
                Log.raw_log.ilike(search_term),
            )
        )
    
    # IP filter
    if source_ip:
        query = query.filter(Log.source_ip == source_ip)
    
    # Method filter
    if method:
        query = query.filter(Log.method == method.upper())
    
    # Status code filter
    if status_code is not None:
        query = query.filter(Log.status_code == status_code)
    
    # Event type filter
    if event_type:
        query = query.filter(Log.event_type == event_type)
    
    # Username filter
    if username:
        query = query.filter(Log.username.ilike(f"%{username}%"))
    
    # Date range filter
    if date_from:
        try:
            date_from_obj = datetime.fromisoformat(date_from.replace("Z", "+00:00"))
            query = query.filter(Log.timestamp >= date_from_obj)
        except ValueError:
            pass
    
    if date_to:
        try:
            date_to_obj = datetime.fromisoformat(date_to.replace("Z", "+00:00"))
            query = query.filter(Log.timestamp <= date_to_obj)
        except ValueError:
            pass
    
    # Get total count
    total = query.count()
    
    # Apply pagination
    logs = (
        query.order_by(Log.timestamp.desc())
        .offset((page - 1) * limit)
        .limit(limit)
        .all()
    )
    
    return {
        "total": total,
        "page": page,
        "limit": limit,
        "total_pages": (total + limit - 1) // limit if limit > 0 else 0,
        "data": logs,
    }


def get_log_statistics(db: Session) -> Dict:
    """
    Get log statistics for dashboard
    
    Returns:
        Dictionary with various statistics
    """
    total_logs = db.query(func.count(Log.id)).scalar()
    
    # Status code distribution
    status_distribution = (
        db.query(Log.status_code, func.count(Log.id))
        .filter(Log.status_code.isnot(None))
        .group_by(Log.status_code)
        .all()
    )
    
    # Method distribution
    method_distribution = (
        db.query(Log.method, func.count(Log.id))
        .filter(Log.method.isnot(None))
        .group_by(Log.method)
        .all()
    )
    
    # Event type distribution
    event_distribution = (
        db.query(Log.event_type, func.count(Log.id))
        .filter(Log.event_type.isnot(None))
        .group_by(Log.event_type)
        .all()
    )
    
    return {
        "total_logs": total_logs,
        "status_distribution": {str(code): count for code, count in status_distribution},
        "method_distribution": {method: count for method, count in method_distribution},
        "event_distribution": {event: count for event, count in event_distribution},
    }

