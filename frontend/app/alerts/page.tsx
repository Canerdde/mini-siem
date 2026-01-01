/**
 * Alerts Page
 */
"use client";

import { useEffect, useState, useCallback } from "react";
import { getAlerts } from "@/services/api";
import { connectSocket } from "@/services/socket";
import { showAlertToast } from "@/components/AlertToast";
import AlertTable from "@/components/AlertTable";
import { Alert } from "@/types";

export default function AlertsPage() {
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [filters, setFilters] = useState({
    status: "",
    severity: "",
    threat_type: "",
  });

  const fetchAlerts = useCallback(async () => {
    try {
      setLoading(true);
      const params: any = { limit: 100 };
      if (filters.status) params.status = filters.status;
      if (filters.severity) params.severity = filters.severity;
      if (filters.threat_type) params.threat_type = filters.threat_type;

      const response = await getAlerts(params);
      setAlerts(response.data);
      setError(null);
    } catch (err: any) {
      console.error("Error fetching alerts:", err);
      setError(err.response?.data?.detail || "Failed to load alerts");
    } finally {
      setLoading(false);
    }
  }, [filters]);

  useEffect(() => {
    fetchAlerts();
  }, [fetchAlerts]);

  // Set up WebSocket for real-time alert updates
  useEffect(() => {
    const socket = connectSocket();

    const unsubscribe = socket.on("NEW_ALERT", (message) => {
      console.log("New alert received on alerts page:", message.data);
      
      // Show toast notification
      showAlertToast(message.data as Alert);
      
      // Add new alert to the top of the list
      setAlerts((prev) => {
        // Check if alert already exists (avoid duplicates)
        const exists = prev.some((alert) => alert.id === message.data.id);
        if (exists) return prev;
        
        return [message.data as Alert, ...prev];
      });
    });

    return () => {
      unsubscribe();
    };
  }, []);

  if (loading) {
    return (
      <div className="flex items-center justify-center min-h-screen">
        <div className="text-center">
          <div className="animate-spin rounded-full h-12 w-12 border-b-2 border-cyan-500 mx-auto"></div>
          <p className="mt-4 text-gray-400">Loading alerts...</p>
        </div>
      </div>
    );
  }

  return (
    <div className="p-6 max-w-7xl mx-auto">
      <div className="mb-6">
        <h1 className="text-3xl font-bold text-white mb-2">Security Alerts</h1>
        <p className="text-gray-400">
          View and manage security alerts and threats
        </p>
      </div>

      {/* Filters */}
      <div className="bg-siem-card border border-siem-border rounded-lg p-4 mb-6">
        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
          <div>
            <label className="block text-sm font-medium text-gray-300 mb-2">
              Status
            </label>
            <select
              value={filters.status}
              onChange={(e) =>
                setFilters({ ...filters, status: e.target.value })
              }
              className="w-full bg-siem-dark border border-siem-border rounded px-3 py-2 text-white"
            >
              <option value="">All</option>
              <option value="new">New</option>
              <option value="in_progress">In Progress</option>
              <option value="resolved">Resolved</option>
              <option value="false_positive">False Positive</option>
            </select>
          </div>
          <div>
            <label className="block text-sm font-medium text-gray-300 mb-2">
              Severity
            </label>
            <select
              value={filters.severity}
              onChange={(e) =>
                setFilters({ ...filters, severity: e.target.value })
              }
              className="w-full bg-siem-dark border border-siem-border rounded px-3 py-2 text-white"
            >
              <option value="">All</option>
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
            </select>
          </div>
          <div>
            <label className="block text-sm font-medium text-gray-300 mb-2">
              Threat Type
            </label>
            <select
              value={filters.threat_type}
              onChange={(e) =>
                setFilters({ ...filters, threat_type: e.target.value })
              }
              className="w-full bg-siem-dark border border-siem-border rounded px-3 py-2 text-white"
            >
              <option value="">All</option>
              <option value="brute_force">Brute Force</option>
              <option value="sql_injection">SQL Injection</option>
              <option value="xss">XSS</option>
              <option value="suspicious_ip">Suspicious IP</option>
              <option value="unauthorized_access">Unauthorized Access</option>
              <option value="malicious_payload">Malicious Payload</option>
            </select>
          </div>
        </div>
      </div>

      {error && (
        <div className="bg-red-500/10 border border-red-500/50 rounded-lg p-4 mb-6">
          <p className="text-red-400">{error}</p>
        </div>
      )}

      <AlertTable alerts={alerts} onAlertUpdate={fetchAlerts} />
    </div>
  );
}

