"""
WebSocket Connection Manager for Real-Time Updates
"""
from typing import List, Set
from fastapi import WebSocket
import json
import logging

logger = logging.getLogger(__name__)


class ConnectionManager:
    """
    Manages WebSocket connections for real-time updates
    """
    
    def __init__(self):
        self.active_connections: List[WebSocket] = []
        self.connection_ids: Set[int] = set()
    
    async def connect(self, websocket: WebSocket):
        """
        Accept a new WebSocket connection
        
        Args:
            websocket: WebSocket connection to accept
        """
        await websocket.accept()
        self.active_connections.append(websocket)
        connection_id = id(websocket)
        self.connection_ids.add(connection_id)
        logger.info(f"WebSocket connected. Total connections: {len(self.active_connections)}")
    
    def disconnect(self, websocket: WebSocket):
        """
        Remove a WebSocket connection
        
        Args:
            websocket: WebSocket connection to remove
        """
        if websocket in self.active_connections:
            self.active_connections.remove(websocket)
            connection_id = id(websocket)
            self.connection_ids.discard(connection_id)
            logger.info(f"WebSocket disconnected. Total connections: {len(self.active_connections)}")
    
    async def send_personal_message(self, message: dict, websocket: WebSocket):
        """
        Send a message to a specific WebSocket connection
        
        Args:
            message: Message dictionary to send
            websocket: Target WebSocket connection
        """
        try:
            await websocket.send_json(message)
        except Exception as e:
            logger.error(f"Error sending personal message: {e}")
            self.disconnect(websocket)
    
    async def broadcast(self, message: dict):
        """
        Broadcast a message to all connected WebSocket clients
        
        Args:
            message: Message dictionary to broadcast
        """
        if not self.active_connections:
            return
        
        disconnected = []
        for connection in self.active_connections:
            try:
                await connection.send_json(message)
            except Exception as e:
                logger.error(f"Error broadcasting to connection: {e}")
                disconnected.append(connection)
        
        # Remove disconnected connections
        for connection in disconnected:
            self.disconnect(connection)
        
        logger.debug(f"Broadcasted message to {len(self.active_connections)} connections")
    
    async def broadcast_alert(self, alert_data: dict):
        """
        Broadcast a new alert event
        
        Args:
            alert_data: Alert data dictionary
        """
        message = {
            "event": "NEW_ALERT",
            "data": alert_data,
            "timestamp": alert_data.get("timestamp") or alert_data.get("created_at")
        }
        await self.broadcast(message)
    
    async def broadcast_dashboard_update(self, dashboard_data: dict):
        """
        Broadcast dashboard statistics update
        
        Args:
            dashboard_data: Dashboard data dictionary
        """
        message = {
            "event": "DASHBOARD_UPDATE",
            "data": dashboard_data,
            "timestamp": dashboard_data.get("timestamp")
        }
        await self.broadcast(message)
    
    async def broadcast_log(self, log_data: dict):
        """
        Broadcast a new log event
        
        Args:
            log_data: Log data dictionary
        """
        message = {
            "event": "NEW_LOG",
            "data": log_data,
            "timestamp": log_data.get("timestamp") or log_data.get("created_at")
        }
        await self.broadcast(message)
    
    def get_connection_count(self) -> int:
        """
        Get the number of active connections
        
        Returns:
            Number of active WebSocket connections
        """
        return len(self.active_connections)


# Global connection manager instance
manager = ConnectionManager()

