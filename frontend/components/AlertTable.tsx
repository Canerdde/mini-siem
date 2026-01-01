/**
 * Alert Table Component
 */
"use client";

import { Alert } from "@/types";
import { updateAlert } from "@/services/api";
import { useState } from "react";
import ConfirmModal from "./ConfirmModal";

interface AlertTableProps {
  alerts: Alert[];
  onAlertClick?: (alert: Alert) => void;
  onAlertUpdate?: () => void;
}

export default function AlertTable({ alerts, onAlertClick, onAlertUpdate }: AlertTableProps) {
  const [updating, setUpdating] = useState<number | null>(null);
  const [confirmModal, setConfirmModal] = useState<{
    isOpen: boolean;
    alertId: number | null;
  }>({ isOpen: false, alertId: null });

  const handleUpdate = async (alertId: number, updateData: any) => {
    try {
      setUpdating(alertId);
      await updateAlert(alertId, updateData);
      onAlertUpdate?.();
    } catch (error) {
      console.error("Error updating alert:", error);
      alert("Failed to update alert");
    } finally {
      setUpdating(null);
    }
  };
  const getSeverityColor = (severity: string) => {
    switch (severity?.toLowerCase()) {
      case "critical":
        return "text-red-500 bg-red-500/10 border-red-500/50";
      case "high":
        return "text-orange-500 bg-orange-500/10 border-orange-500/50";
      case "medium":
        return "text-yellow-500 bg-yellow-500/10 border-yellow-500/50";
      case "low":
        return "text-blue-500 bg-blue-500/10 border-blue-500/50";
      default:
        return "text-gray-400 bg-gray-500/10 border-gray-500/50";
    }
  };

  const formatDate = (dateString: string) => {
    if (!dateString) return "N/A";
    const date = new Date(dateString);
    return date.toLocaleString("en-US", {
      month: "short",
      day: "numeric",
      hour: "2-digit",
      minute: "2-digit",
    });
  };

  const formatThreatType = (type: string) => {
    if (!type) return "Unknown";
    return type
      .split("_")
      .map((word) => word.charAt(0).toUpperCase() + word.slice(1))
      .join(" ");
  };

  const getRiskColor = (score: number | undefined): string => {
    if (score === undefined || score === null) return "text-gray-400";
    if (score >= 80) return "text-red-500 font-bold";
    if (score >= 60) return "text-orange-500 font-semibold";
    if (score >= 40) return "text-yellow-500";
    return "text-green-500";
  };

  const getRiskBgColor = (score: number | undefined): string => {
    if (score === undefined || score === null) return "bg-gray-500/10";
    if (score >= 80) return "bg-red-500/20";
    if (score >= 60) return "bg-orange-500/20";
    if (score >= 40) return "bg-yellow-500/20";
    return "bg-green-500/20";
  };

  if (!alerts || alerts.length === 0) {
    return (
      <div className="bg-siem-card border border-siem-border rounded-lg p-8 text-center">
        <p className="text-gray-400">No alerts found</p>
      </div>
    );
  }

  return (
    <div className="bg-siem-card border border-siem-border rounded-lg overflow-hidden">
      <div className="px-6 py-4 border-b border-siem-border">
        <h2 className="text-lg font-semibold text-white">Recent Alerts</h2>
      </div>
      <div className="overflow-x-auto">
        <table className="w-full">
          <thead>
            <tr className="text-left border-b border-siem-border">
                      <th className="px-6 py-3 text-xs font-medium text-gray-400 uppercase tracking-wider">
                        Threat Type
                      </th>
                      <th className="px-6 py-3 text-xs font-medium text-gray-400 uppercase tracking-wider">
                        MITRE ID
                      </th>
              <th className="px-6 py-3 text-xs font-medium text-gray-400 uppercase tracking-wider">
                Severity
              </th>
              <th className="px-6 py-3 text-xs font-medium text-gray-400 uppercase tracking-wider">
                Risk Score
              </th>
              <th className="px-6 py-3 text-xs font-medium text-gray-400 uppercase tracking-wider">
                Source IP
              </th>
              <th className="px-6 py-3 text-xs font-medium text-gray-400 uppercase tracking-wider">
                User
              </th>
              <th className="px-6 py-3 text-xs font-medium text-gray-400 uppercase tracking-wider">
                Time
              </th>
              <th className="px-6 py-3 text-xs font-medium text-gray-400 uppercase tracking-wider">
                Status
              </th>
              <th className="px-6 py-3 text-xs font-medium text-gray-400 uppercase tracking-wider">
                Actions
              </th>
            </tr>
          </thead>
          <tbody className="divide-y divide-siem-border">
            {alerts.map((alert) => (
              <tr
                key={alert.id}
                onClick={() => onAlertClick?.(alert)}
                className={`hover:bg-siem-border/50 transition-colors ${
                  onAlertClick ? "cursor-pointer" : ""
                }`}
              >
                <td className="px-6 py-4 whitespace-nowrap">
                  <span className="text-sm text-white">
                    {formatThreatType(alert.threat_type || "")}
                  </span>
                </td>
                <td className="px-6 py-4 whitespace-nowrap">
                  {alert.mitre_id ? (
                    <span className="inline-flex items-center px-2 py-1 rounded text-xs font-bold bg-cyan-500/20 text-cyan-400 border border-cyan-500/50">
                      {alert.mitre_id}
                    </span>
                  ) : (
                    <span className="text-xs text-gray-500">N/A</span>
                  )}
                </td>
                <td className="px-6 py-4 whitespace-nowrap">
                  <span
                    className={`inline-flex items-center px-2.5 py-0.5 rounded-full text-xs font-medium border ${getSeverityColor(
                      alert.severity || ""
                    )}`}
                  >
                    {alert.severity?.toUpperCase() || "UNKNOWN"}
                  </span>
                </td>
                <td className="px-6 py-4 whitespace-nowrap">
                  <div className={`inline-flex items-center px-3 py-1 rounded-lg ${getRiskBgColor(alert.risk_score)}`}>
                    <span className={`text-sm font-bold ${getRiskColor(alert.risk_score)}`}>
                      {alert.risk_score ?? 0}
                    </span>
                    <span className="text-xs text-gray-400 ml-1">/100</span>
                  </div>
                </td>
                <td className="px-6 py-4 whitespace-nowrap">
                  <span className="text-sm text-gray-300 font-mono">
                    {alert.source_ip || "N/A"}
                  </span>
                </td>
                <td className="px-6 py-4 whitespace-nowrap">
                  <span className="text-sm text-gray-300">
                    {alert.affected_user || "N/A"}
                  </span>
                </td>
                <td className="px-6 py-4 whitespace-nowrap">
                  <span className="text-sm text-gray-400">
                    {formatDate(alert.timestamp || "")}
                  </span>
                </td>
                <td className="px-6 py-4 whitespace-nowrap">
                  <span className="text-xs text-gray-400 capitalize">
                    {alert.status || "new"}
                  </span>
                </td>
                <td className="px-6 py-4 whitespace-nowrap">
                  <div className="flex items-center gap-2">
                    {alert.status === "new" && (
                      <button
                        onClick={(e) => {
                          e.stopPropagation();
                          handleUpdate(alert.id, { status: "in_progress" });
                        }}
                        disabled={updating === alert.id}
                        className="px-2 py-1 text-xs bg-yellow-600 hover:bg-yellow-700 text-white rounded disabled:opacity-50 disabled:cursor-not-allowed"
                      >
                        {updating === alert.id ? "..." : "Investigate"}
                      </button>
                    )}
                    {alert.status !== "resolved" && alert.status !== "false_positive" && (
                      <>
                        <button
                          onClick={(e) => {
                            e.stopPropagation();
                            handleUpdate(alert.id, { status: "resolved", resolved_by: "Current User" });
                          }}
                          disabled={updating === alert.id}
                          className="px-2 py-1 text-xs bg-green-600 hover:bg-green-700 text-white rounded disabled:opacity-50 disabled:cursor-not-allowed"
                        >
                          {updating === alert.id ? "..." : "Resolve"}
                        </button>
                        <button
                          onClick={(e) => {
                            e.stopPropagation();
                            setConfirmModal({ isOpen: true, alertId: alert.id });
                          }}
                          disabled={updating === alert.id}
                          className="px-2 py-1 text-xs bg-gray-600 hover:bg-gray-700 text-white rounded disabled:opacity-50 disabled:cursor-not-allowed"
                        >
                          {updating === alert.id ? "..." : "False +"}
                        </button>
                      </>
                    )}
                  </div>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      {/* Confirmation Modal */}
      <ConfirmModal
        isOpen={confirmModal.isOpen}
        onClose={() => setConfirmModal({ isOpen: false, alertId: null })}
        onConfirm={() => {
          if (confirmModal.alertId) {
            handleUpdate(confirmModal.alertId, { status: "false_positive" });
          }
        }}
        title="Mark as False Positive?"
        message="Are you sure you want to mark this alert as a false positive? This action cannot be undone."
        confirmText="Mark as False Positive"
        cancelText="Cancel"
        confirmColor="red"
      />
    </div>
  );
}

