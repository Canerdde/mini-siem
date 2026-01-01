/**
 * TypeScript type definitions
 */

export interface Alert {
  id: number;
  threat_type: string;
  severity: string;
  status: string;
  title: string;
  description: string;
  source_ip: string | null;
  destination_ip: string | null;
  affected_user: string | null;
  timestamp: string;
  created_at: string;
  updated_at?: string;
  resolved_at?: string;
  resolved_by?: string;
  assigned_to?: string | null;
  notes?: string | null;
  risk_score?: number;
  mitre_id?: string | null; // MITRE ATT&CK Technique ID
}

export interface Log {
  id: number;
  timestamp: string;
  source_ip: string | null;
  destination_ip: string | null;
  source_port: number | null;
  destination_port: number | null;
  protocol: string | null;
  method: string | null;
  path: string | null;
  status_code: number | null;
  user_agent: string | null;
  username: string | null;
  event_type: string | null;
  created_at: string;
}

export interface DashboardData {
  total_logs: number;
  total_alerts: number;
  alerts_today: number;
  critical_alerts: number;
  logs_24h: number;
  alerts_24h: number;
  severity_distribution: {
    critical: number;
    high: number;
    medium: number;
    low: number;
  };
  threat_distribution: Record<string, number>;
  status_distribution: Record<string, number>;
  top_source_ips: Array<{ ip: string; count: number }>;
  top_alert_ips: Array<{ ip: string; count: number }>;
  recent_alerts: Alert[];
}

