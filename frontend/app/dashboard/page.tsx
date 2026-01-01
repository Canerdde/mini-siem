/**
 * Dashboard Page
 */
"use client";

import { useEffect, useState, useRef } from "react";
import { getDashboard, getTimeline } from "@/services/api";
import { connectSocket } from "@/services/socket";
import { showAlertToast } from "@/components/AlertToast";
import StatsCard from "@/components/StatsCard";
import AlertTable from "@/components/AlertTable";
import Charts from "@/components/Charts";
import Heatmap from "@/components/Heatmap";
import AttackChains from "@/components/AttackChains";
import MitreMatrix from "@/components/MitreMatrix";
import { DashboardData, Alert } from "@/types";

export default function Dashboard() {
  const [dashboardData, setDashboardData] = useState<DashboardData | null>(null);
  const [timelineData, setTimelineData] = useState<any>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const mountedRef = useRef(false);
  const wsInitializedRef = useRef(false);

  // Initial data fetch - only once
  useEffect(() => {
    if (mountedRef.current) return;
    mountedRef.current = true;

    const loadData = async () => {
      try {
        console.log("[Dashboard] Fetching data...");
        setLoading(true);
        
        const dashboardPromise = getDashboard();
        const timelinePromise = getTimeline(24);
        
        const [dashboardRes, timelineRes] = await Promise.all([
          dashboardPromise,
          timelinePromise,
        ]);
        
        console.log("[Dashboard] Data loaded successfully");
        setDashboardData(dashboardRes.data);
        setTimelineData(timelineRes.data);
        setError(null);
      } catch (err: any) {
        console.error("[Dashboard] Error:", err);
        const errorMsg = err.response?.data?.detail || err.message || "Failed to load dashboard data";
        setError(errorMsg);
      } finally {
        setLoading(false);
      }
    };

    loadData();
  }, []);

  // WebSocket setup - only once
  useEffect(() => {
    if (wsInitializedRef.current) {
      console.log("[Dashboard] ⚠️ WebSocket already initialized, skipping...");
      return;
    }
    wsInitializedRef.current = true;

    console.log("[Dashboard] 🔌 Setting up WebSocket for real-time updates...");
    const socket = connectSocket();

    // Ensure connection is established
    if (!socket.isConnected()) {
      console.log("[Dashboard] WebSocket not connected, connecting...");
      socket.connect();
    }

    // Set up listeners immediately
    console.log("[Dashboard] Setting up WebSocket listeners...");
    console.log("[Dashboard] WebSocket connection status:", socket.isConnected() ? "✅ Connected" : "❌ Not connected");
    
    // Test: Check if handlers are being registered
    console.log("[Dashboard] Registering NEW_ALERT handler...");
    console.log("[Dashboard] Registering NEW_LOG handler...");

      const unsubscribeAlert = socket.on("NEW_ALERT", (message) => {
        console.log("[Dashboard] 🔥 NEW_ALERT event received:", message);
        
        if (!message || !message.data) {
          console.error("[Dashboard] ❌ Invalid alert message:", message);
          return;
        }

        const alert = message.data as Alert;
        console.log("[Dashboard] ✅ New alert received, refreshing dashboard data...");
        showAlertToast(alert);
        
        // Refresh entire dashboard data to ensure everything is up-to-date
        getDashboard()
          .then((res) => {
            console.log("[Dashboard] ✅ Dashboard data refreshed:", res.data);
            setDashboardData(res.data);
          })
          .catch((err) => {
            console.error("[Dashboard] ❌ Error refreshing dashboard:", err);
            // Fallback: update state manually
            setDashboardData((prev) => {
              if (!prev) return prev;
              
              // Check if alert already exists (avoid duplicates)
              const exists = prev.recent_alerts?.some(a => a.id === alert.id);
              if (exists) {
                console.log("[Dashboard] ⚠️ Alert already exists, skipping:", alert.id);
                return prev;
              }
              
              return {
                ...prev,
                total_alerts: prev.total_alerts + 1,
                alerts_today: prev.alerts_today + 1,
                alerts_24h: prev.alerts_24h + 1,
                critical_alerts: alert.severity === "critical" ? prev.critical_alerts + 1 : prev.critical_alerts,
                recent_alerts: [alert, ...(prev.recent_alerts || []).slice(0, 9)],
                severity_distribution: {
                  ...prev.severity_distribution,
                  [alert.severity?.toLowerCase() || "low"]:
                    (prev.severity_distribution[alert.severity?.toLowerCase() || "low"] || 0) + 1,
                },
                threat_distribution: {
                  ...prev.threat_distribution,
                  [alert.threat_type || "unknown"]:
                    (prev.threat_distribution[alert.threat_type || "unknown"] || 0) + 1,
                },
              };
            });
          });

        // Refresh timeline
        getTimeline(24)
          .then((res) => setTimelineData(res.data))
          .catch((err) => console.error("[Dashboard] Timeline refresh error:", err));
      });

      const unsubscribeLog = socket.on("NEW_LOG", (message) => {
        console.log("[Dashboard] 🔥 NEW_LOG event received:", message);
        
        if (!message || !message.data) {
          console.error("[Dashboard] ❌ Invalid log message:", message);
          return;
        }
        
        console.log("[Dashboard] ✅ New log received, refreshing dashboard data...");
        
        // Refresh entire dashboard data to ensure everything is up-to-date
        getDashboard()
          .then((res) => {
            console.log("[Dashboard] ✅ Dashboard data refreshed:", res.data);
            setDashboardData(res.data);
          })
          .catch((err) => {
            console.error("[Dashboard] ❌ Error refreshing dashboard:", err);
            // Fallback: update state manually
            setDashboardData((prev) => {
              if (!prev) return prev;
              return {
                ...prev,
                total_logs: prev.total_logs + 1,
                logs_24h: prev.logs_24h + 1,
              };
            });
          });

        // Refresh timeline
        getTimeline(24)
          .then((res) => setTimelineData(res.data))
          .catch((err) => console.error("[Dashboard] Timeline refresh error:", err));
      });

      const unsubscribeConnected = socket.on("CONNECTED", (message) => {
        console.log("[Dashboard] ✅ WebSocket CONNECTED event:", message);
      });

    console.log("[Dashboard] ✅ All WebSocket listeners registered successfully!");

    // Monitor connection status
    if (!socket.isConnected()) {
      console.log("[Dashboard] WebSocket not connected yet, waiting for connection...");
      const waitForConnection = setInterval(() => {
        if (socket.isConnected()) {
          console.log("[Dashboard] ✅ WebSocket connected, listeners are ready!");
          clearInterval(waitForConnection);
        }
      }, 500);
      
      setTimeout(() => {
        clearInterval(waitForConnection);
        if (!socket.isConnected()) {
          console.warn("[Dashboard] ⚠️ WebSocket connection timeout, but listeners are set up anyway...");
        }
      }, 5000);
    } else {
      console.log("[Dashboard] ✅ WebSocket already connected, listeners are ready!");
    }

    return () => {
      console.log("[Dashboard] useEffect cleanup: removing WebSocket listeners...");
      unsubscribeAlert();
      unsubscribeLog();
      unsubscribeConnected();
      wsInitializedRef.current = false;
    };
  }, []);

  if (loading) {
    return (
      <div className="flex items-center justify-center min-h-screen">
        <div className="text-center">
          <div className="animate-spin rounded-full h-12 w-12 border-b-2 border-cyan-500 mx-auto"></div>
          <p className="mt-4 text-gray-400">Loading dashboard...</p>
        </div>
      </div>
    );
  }

  if (error) {
    return (
      <div className="flex items-center justify-center min-h-screen">
        <div className="text-center max-w-md">
          <p className="text-red-500 text-lg mb-2">Error Loading Dashboard</p>
          <p className="text-gray-400 mb-4">{error}</p>
          <button
            onClick={() => {
              mountedRef.current = false;
              setLoading(true);
              setError(null);
              window.location.reload();
            }}
            className="px-4 py-2 bg-cyan-500 text-white rounded hover:bg-cyan-600"
          >
            Retry
          </button>
        </div>
      </div>
    );
  }

  if (!dashboardData) {
    return (
      <div className="flex items-center justify-center min-h-screen">
        <div className="text-center">
          <p className="text-gray-400">No data available</p>
        </div>
      </div>
    );
  }

  return (
    <div className="p-6 max-w-7xl mx-auto">
      <div className="mb-6">
        <h1 className="text-3xl font-bold text-white mb-2">Security Dashboard</h1>
        <p className="text-gray-400">Real-time security monitoring and threat detection</p>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-6 mb-6">
        <StatsCard
          title="Total Logs"
          value={dashboardData.total_logs}
          subtitle="All time"
          color="blue"
          icon="📊"
          delay={0}
        />
        <StatsCard
          title="Total Alerts"
          value={dashboardData.total_alerts}
          subtitle={`${dashboardData.alerts_today} today`}
          color="red"
          icon="🚨"
          delay={0.1}
        />
        <StatsCard
          title="Critical Alerts"
          value={dashboardData.critical_alerts}
          subtitle="Requires immediate attention"
          color="red"
          icon="⚠️"
          delay={0.2}
        />
        <StatsCard
          title="24h Alerts"
          value={dashboardData.alerts_24h}
          subtitle="Last 24 hours"
          color="yellow"
          icon="⏰"
          delay={0.3}
        />
      </div>

      <Charts dashboardData={dashboardData} timelineData={timelineData} />

      {timelineData?.logs_timeline && (
        <div className="mt-6">
          <Heatmap
            hourlyData={timelineData.logs_timeline.map((item: any) => item.count || 0)}
            title="Hourly Activity Heatmap"
            maxValue={Math.max(...(timelineData.logs_timeline.map((item: any) => item.count || 0)), 1)}
          />
        </div>
      )}

      <div className="mt-6">
        <AlertTable 
          alerts={dashboardData.recent_alerts || []} 
          onAlertUpdate={async () => {
            // Refresh dashboard data after alert update
            try {
              const dashboardRes = await getDashboard();
              setDashboardData(dashboardRes.data);
            } catch (err) {
              console.error("Error refreshing dashboard:", err);
            }
          }}
        />
      </div>

      <div className="mt-6">
        <AttackChains />
      </div>

      <div className="mt-6">
        <MitreMatrix />
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-6 mt-6">
        <div className="bg-siem-card border border-siem-border rounded-lg p-6">
          <h3 className="text-lg font-semibold text-white mb-4">Top Source IPs (Logs)</h3>
          <div className="space-y-2">
            {dashboardData.top_source_ips?.slice(0, 5).map((item) => (
              <div
                key={item.ip}
                className="flex justify-between items-center py-2 border-b border-siem-border last:border-0"
              >
                <span className="text-gray-300 font-mono text-sm">{item.ip}</span>
                <span className="text-cyan-400 font-semibold">{item.count}</span>
              </div>
            ))}
          </div>
        </div>

        <div className="bg-siem-card border border-siem-border rounded-lg p-6">
          <h3 className="text-lg font-semibold text-white mb-4">Top Source IPs (Alerts)</h3>
          <div className="space-y-2">
            {dashboardData.top_alert_ips?.slice(0, 5).map((item) => (
              <div
                key={item.ip}
                className="flex justify-between items-center py-2 border-b border-siem-border last:border-0"
              >
                <span className="text-gray-300 font-mono text-sm">{item.ip}</span>
                <span className="text-red-400 font-semibold">{item.count}</span>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
}
