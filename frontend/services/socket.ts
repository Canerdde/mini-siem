/**
 * WebSocket Client Service for Real-Time Updates
 */

export type WebSocketEvent = 
  | "NEW_ALERT"
  | "NEW_LOG"
  | "DASHBOARD_UPDATE"
  | "CONNECTED"
  | "SUBSCRIBED"
  | "pong";

export interface WebSocketMessage {
  event: WebSocketEvent;
  data?: any;
  timestamp?: string;
  message?: string;
  connections?: number;
}

export type MessageHandler = (message: WebSocketMessage) => void;

class WebSocketClient {
  private socket: WebSocket | null = null;
  private reconnectAttempts = 0;
  private maxReconnectAttempts = 5;
  private reconnectDelay = 3000; // 3 seconds
  private handlers: Map<WebSocketEvent, Set<MessageHandler>> = new Map();
  private url: string;
  private isConnecting = false;

  constructor(url: string = "ws://localhost:8000/ws") {
    this.url = url;
  }

  /**
   * Connect to WebSocket server
   */
  connect(): void {
    if (this.socket?.readyState === WebSocket.OPEN || this.isConnecting) {
      return;
    }

    this.isConnecting = true;

    try {
      this.socket = new WebSocket(this.url);

      this.socket.onopen = () => {
        console.log("🔌 WebSocket connected");
        this.isConnecting = false;
        this.reconnectAttempts = 0;
        this.sendPing();
      };

      this.socket.onmessage = (event) => {
        try {
          const message: WebSocketMessage = JSON.parse(event.data);
          this.handleMessage(message);
        } catch (error) {
          console.error("Error parsing WebSocket message:", error);
        }
      };

      this.socket.onerror = (error) => {
        console.error("WebSocket error:", error);
        this.isConnecting = false;
      };

      this.socket.onclose = () => {
        console.log("🔌 WebSocket disconnected");
        this.isConnecting = false;
        this.socket = null;
        this.attemptReconnect();
      };
    } catch (error) {
      console.error("Error creating WebSocket connection:", error);
      this.isConnecting = false;
      this.attemptReconnect();
    }
  }

  /**
   * Disconnect from WebSocket server
   */
  disconnect(): void {
    if (this.socket) {
      this.socket.close();
      this.socket = null;
    }
    this.handlers.clear();
  }

  /**
   * Subscribe to a specific event type
   */
  on(event: WebSocketEvent, handler: MessageHandler): () => void {
    if (!this.handlers.has(event)) {
      this.handlers.set(event, new Set());
    }
    this.handlers.get(event)!.add(handler);

    // Return unsubscribe function
    return () => {
      this.handlers.get(event)?.delete(handler);
    };
  }

  /**
   * Unsubscribe from a specific event type
   */
  off(event: WebSocketEvent, handler: MessageHandler): void {
    this.handlers.get(event)?.delete(handler);
  }

  /**
   * Send a message to the server
   */
  send(message: any): void {
    if (this.socket?.readyState === WebSocket.OPEN) {
      this.socket.send(JSON.stringify(message));
    } else {
      console.warn("WebSocket is not connected. Message not sent:", message);
    }
  }

  /**
   * Handle incoming messages
   */
  private handleMessage(message: WebSocketMessage): void {
    // Call handlers for this specific event
    const eventHandlers = this.handlers.get(message.event);
    if (eventHandlers) {
      eventHandlers.forEach((handler) => {
        try {
          handler(message);
        } catch (error) {
          console.error("Error in WebSocket message handler:", error);
        }
      });
    }

    // Also call handlers for "all events" if registered
    const allHandlers = this.handlers.get("*" as WebSocketEvent);
    if (allHandlers) {
      allHandlers.forEach((handler) => {
        try {
          handler(message);
        } catch (error) {
          console.error("Error in WebSocket message handler:", error);
        }
      });
    }
  }

  /**
   * Send ping to keep connection alive
   */
  private sendPing(): void {
    if (this.socket?.readyState === WebSocket.OPEN) {
      this.send("ping");
      // Send ping every 30 seconds
      setTimeout(() => this.sendPing(), 30000);
    }
  }

  /**
   * Attempt to reconnect to WebSocket server
   */
  private attemptReconnect(): void {
    if (this.reconnectAttempts >= this.maxReconnectAttempts) {
      console.error("Max reconnection attempts reached");
      return;
    }

    this.reconnectAttempts++;
    const delay = this.reconnectDelay * this.reconnectAttempts;

    console.log(
      `Attempting to reconnect in ${delay / 1000} seconds... (${this.reconnectAttempts}/${this.maxReconnectAttempts})`
    );

    setTimeout(() => {
      this.connect();
    }, delay);
  }

  /**
   * Check if WebSocket is connected
   */
  isConnected(): boolean {
    return this.socket?.readyState === WebSocket.OPEN;
  }
}

// Create singleton instance
const wsClient = new WebSocketClient();

/**
 * Connect to WebSocket server
 */
export const connectSocket = (): WebSocketClient => {
  wsClient.connect();
  return wsClient;
};

/**
 * Get WebSocket client instance
 */
export const getSocketClient = (): WebSocketClient => {
  return wsClient;
};

/**
 * Disconnect from WebSocket server
 */
export const disconnectSocket = (): void => {
  wsClient.disconnect();
};

export default wsClient;

