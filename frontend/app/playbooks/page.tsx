/**
 * SOAR Playbooks Management Page
 */
"use client";

import { useEffect, useState } from "react";
import { getPlaybooks, createPlaybook, updatePlaybook, deletePlaybook } from "@/services/api";
import { motion } from "framer-motion";

interface Playbook {
  id: number;
  name: string;
  description: string | null;
  trigger: string;
  severity: string | null;
  action: string;
  action_config: string | null;
  enabled: boolean;
  execution_count: number;
  last_executed: string | null;
  created_at: string;
  updated_at: string | null;
}

const THREAT_TYPES = [
  "brute_force",
  "sql_injection",
  "xss",
  "suspicious_ip",
  "unauthorized_access",
  "malicious_payload",
  "rate_limit_exceeded",
  "unknown",
];

const SEVERITY_LEVELS = ["low", "medium", "high", "critical"];

const ACTIONS = [
  { value: "block_ip", label: "Block IP", description: "Block the source IP address" },
  { value: "send_email", label: "Send Email", description: "Send email notification" },
  { value: "send_slack", label: "Send Slack", description: "Send Slack notification" },
  { value: "webhook", label: "Webhook", description: "Send webhook notification" },
  { value: "auto_resolve", label: "Auto Resolve", description: "Automatically resolve the alert" },
  { value: "isolate", label: "Isolate Resource", description: "Isolate the affected resource" },
];

export default function PlaybooksPage() {
  const [playbooks, setPlaybooks] = useState<Playbook[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [showCreateModal, setShowCreateModal] = useState(false);
  const [editingPlaybook, setEditingPlaybook] = useState<Playbook | null>(null);
  const [formData, setFormData] = useState({
    name: "",
    description: "",
    trigger: "brute_force",
    severity: "",
    action: "block_ip",
    action_config: "",
    enabled: true,
  });

  useEffect(() => {
    loadPlaybooks();
  }, []);

  const loadPlaybooks = async () => {
    try {
      setLoading(true);
      const response = await getPlaybooks();
      setPlaybooks(response.data || []);
      setError(null);
    } catch (err: any) {
      console.error("Error loading playbooks:", err);
      setError(err.response?.data?.detail || "Failed to load playbooks");
    } finally {
      setLoading(false);
    }
  };

  const handleCreate = async () => {
    try {
      const payload = {
        ...formData,
        severity: formData.severity || null,
        action_config: formData.action_config || null,
      };
      await createPlaybook(payload);
      setShowCreateModal(false);
      resetForm();
      loadPlaybooks();
    } catch (err: any) {
      console.error("Error creating playbook:", err);
      alert(err.response?.data?.detail || "Failed to create playbook");
    }
  };

  const handleUpdate = async () => {
    if (!editingPlaybook) return;
    try {
      const payload = {
        ...formData,
        severity: formData.severity || null,
        action_config: formData.action_config || null,
      };
      await updatePlaybook(editingPlaybook.id, payload);
      setEditingPlaybook(null);
      resetForm();
      loadPlaybooks();
    } catch (err: any) {
      console.error("Error updating playbook:", err);
      alert(err.response?.data?.detail || "Failed to update playbook");
    }
  };

  const handleDelete = async (id: number) => {
    if (!confirm("Are you sure you want to delete this playbook?")) return;
    try {
      await deletePlaybook(id);
      loadPlaybooks();
    } catch (err: any) {
      console.error("Error deleting playbook:", err);
      alert(err.response?.data?.detail || "Failed to delete playbook");
    }
  };

  const handleToggleEnabled = async (playbook: Playbook) => {
    try {
      await updatePlaybook(playbook.id, { enabled: !playbook.enabled });
      loadPlaybooks();
    } catch (err: any) {
      console.error("Error toggling playbook:", err);
      alert(err.response?.data?.detail || "Failed to update playbook");
    }
  };

  const resetForm = () => {
    setFormData({
      name: "",
      description: "",
      trigger: "brute_force",
      severity: "",
      action: "block_ip",
      action_config: "",
      enabled: true,
    });
  };

  const openEditModal = (playbook: Playbook) => {
    setEditingPlaybook(playbook);
    setFormData({
      name: playbook.name,
      description: playbook.description || "",
      trigger: playbook.trigger,
      severity: playbook.severity || "",
      action: playbook.action,
      action_config: playbook.action_config || "",
      enabled: playbook.enabled,
    });
  };

  const getActionLabel = (action: string) => {
    return ACTIONS.find((a) => a.value === action)?.label || action;
  };

  const getSeverityColor = (severity: string | null) => {
    if (!severity) return "bg-gray-500";
    switch (severity.toLowerCase()) {
      case "critical":
        return "bg-red-600";
      case "high":
        return "bg-orange-500";
      case "medium":
        return "bg-yellow-500";
      case "low":
        return "bg-green-500";
      default:
        return "bg-gray-500";
    }
  };

  if (loading) {
    return (
      <div className="flex items-center justify-center min-h-screen">
        <div className="text-center">
          <div className="animate-spin rounded-full h-12 w-12 border-b-2 border-cyan-500 mx-auto"></div>
          <p className="mt-4 text-gray-400">Loading playbooks...</p>
        </div>
      </div>
    );
  }

  return (
    <div className="p-6 max-w-7xl mx-auto">
      <div className="mb-6 flex justify-between items-center">
        <div>
          <h1 className="text-3xl font-bold text-white mb-2">SOAR Playbooks</h1>
          <p className="text-gray-400">Automated response actions for security alerts</p>
        </div>
        <button
          onClick={() => {
            resetForm();
            setShowCreateModal(true);
          }}
          className="px-4 py-2 bg-cyan-500 text-white rounded hover:bg-cyan-600 transition-colors"
        >
          + Create Playbook
        </button>
      </div>

      {error && (
        <div className="mb-4 p-4 bg-red-900/30 border border-red-500 rounded text-red-200">
          {error}
        </div>
      )}

      <div className="grid grid-cols-1 gap-4">
        {playbooks.map((playbook) => (
          <motion.div
            key={playbook.id}
            initial={{ opacity: 0, y: 20 }}
            animate={{ opacity: 1, y: 0 }}
            className="bg-siem-card border border-siem-border rounded-lg p-6"
          >
            <div className="flex justify-between items-start">
              <div className="flex-1">
                <div className="flex items-center gap-3 mb-2">
                  <h3 className="text-xl font-semibold text-white">{playbook.name}</h3>
                  <span
                    className={`px-2 py-1 rounded text-xs font-semibold ${
                      playbook.enabled
                        ? "bg-green-500/20 text-green-400"
                        : "bg-gray-500/20 text-gray-400"
                    }`}
                  >
                    {playbook.enabled ? "Enabled" : "Disabled"}
                  </span>
                </div>
                {playbook.description && (
                  <p className="text-gray-400 mb-4">{playbook.description}</p>
                )}
                <div className="grid grid-cols-2 md:grid-cols-4 gap-4 text-sm">
                  <div>
                    <span className="text-gray-500">Trigger:</span>
                    <span className="ml-2 text-cyan-400 font-mono">{playbook.trigger}</span>
                  </div>
                  {playbook.severity && (
                    <div>
                      <span className="text-gray-500">Severity:</span>
                      <span
                        className={`ml-2 px-2 py-1 rounded text-xs ${getSeverityColor(
                          playbook.severity
                        )}`}
                      >
                        {playbook.severity}
                      </span>
                    </div>
                  )}
                  <div>
                    <span className="text-gray-500">Action:</span>
                    <span className="ml-2 text-yellow-400">{getActionLabel(playbook.action)}</span>
                  </div>
                  <div>
                    <span className="text-gray-500">Executions:</span>
                    <span className="ml-2 text-white font-semibold">
                      {playbook.execution_count}
                    </span>
                  </div>
                </div>
                {playbook.last_executed && (
                  <p className="text-xs text-gray-500 mt-2">
                    Last executed: {new Date(playbook.last_executed).toLocaleString()}
                  </p>
                )}
              </div>
              <div className="flex gap-2 ml-4">
                <button
                  onClick={() => handleToggleEnabled(playbook)}
                  className={`px-3 py-1 rounded text-sm ${
                    playbook.enabled
                      ? "bg-yellow-500/20 text-yellow-400 hover:bg-yellow-500/30"
                      : "bg-green-500/20 text-green-400 hover:bg-green-500/30"
                  } transition-colors`}
                >
                  {playbook.enabled ? "Disable" : "Enable"}
                </button>
                <button
                  onClick={() => openEditModal(playbook)}
                  className="px-3 py-1 bg-blue-500/20 text-blue-400 rounded text-sm hover:bg-blue-500/30 transition-colors"
                >
                  Edit
                </button>
                <button
                  onClick={() => handleDelete(playbook.id)}
                  className="px-3 py-1 bg-red-500/20 text-red-400 rounded text-sm hover:bg-red-500/30 transition-colors"
                >
                  Delete
                </button>
              </div>
            </div>
          </motion.div>
        ))}
      </div>

      {playbooks.length === 0 && (
        <div className="text-center py-12">
          <p className="text-gray-400 mb-4">No playbooks found</p>
          <button
            onClick={() => {
              resetForm();
              setShowCreateModal(true);
            }}
            className="px-4 py-2 bg-cyan-500 text-white rounded hover:bg-cyan-600 transition-colors"
          >
            Create Your First Playbook
          </button>
        </div>
      )}

      {/* Create/Edit Modal */}
      {(showCreateModal || editingPlaybook) && (
        <div className="fixed inset-0 bg-black/50 flex items-center justify-center z-50">
          <motion.div
            initial={{ opacity: 0, scale: 0.9 }}
            animate={{ opacity: 1, scale: 1 }}
            className="bg-siem-card border border-siem-border rounded-lg p-6 max-w-2xl w-full mx-4 max-h-[90vh] overflow-y-auto"
          >
            <h2 className="text-2xl font-bold text-white mb-4">
              {editingPlaybook ? "Edit Playbook" : "Create Playbook"}
            </h2>
            <div className="space-y-4">
              <div>
                <label className="block text-gray-300 mb-1">Name *</label>
                <input
                  type="text"
                  value={formData.name}
                  onChange={(e) => setFormData({ ...formData, name: e.target.value })}
                  className="w-full px-3 py-2 bg-siem-bg border border-siem-border rounded text-white placeholder-gray-500 focus:outline-none focus:ring-2 focus:ring-cyan-500"
                  style={{ color: '#ffffff', backgroundColor: '#0a0e27' }}
                  placeholder="e.g., Block Brute Force IPs"
                />
              </div>
              <div>
                <label className="block text-gray-300 mb-1">Description</label>
                <textarea
                  value={formData.description}
                  onChange={(e) => setFormData({ ...formData, description: e.target.value })}
                  className="w-full px-3 py-2 bg-siem-bg border border-siem-border rounded text-white placeholder-gray-500 focus:outline-none focus:ring-2 focus:ring-cyan-500"
                  style={{ color: '#ffffff', backgroundColor: '#0a0e27' }}
                  rows={3}
                  placeholder="Describe what this playbook does..."
                />
              </div>
              <div className="grid grid-cols-2 gap-4">
                <div>
                  <label className="block text-gray-300 mb-1">Trigger (Threat Type) *</label>
                  <select
                    value={formData.trigger}
                    onChange={(e) => setFormData({ ...formData, trigger: e.target.value })}
                    className="w-full px-3 py-2 bg-siem-bg border border-siem-border rounded text-white"
                  >
                    {THREAT_TYPES.map((type) => (
                      <option key={type} value={type}>
                        {type.replace("_", " ")}
                      </option>
                    ))}
                  </select>
                </div>
                <div>
                  <label className="block text-gray-300 mb-1">Severity (Optional)</label>
                  <select
                    value={formData.severity}
                    onChange={(e) => setFormData({ ...formData, severity: e.target.value })}
                    className="w-full px-3 py-2 bg-siem-bg border border-siem-border rounded text-white"
                  >
                    <option value="">Any Severity</option>
                    {SEVERITY_LEVELS.map((sev) => (
                      <option key={sev} value={sev}>
                        {sev}
                      </option>
                    ))}
                  </select>
                </div>
              </div>
              <div>
                <label className="block text-gray-300 mb-1">Action *</label>
                <select
                  value={formData.action}
                  onChange={(e) => setFormData({ ...formData, action: e.target.value })}
                  className="w-full px-3 py-2 bg-siem-bg border border-siem-border rounded text-white focus:outline-none focus:ring-2 focus:ring-cyan-500"
                  style={{ color: '#ffffff', backgroundColor: '#0a0e27' }}
                >
                  {ACTIONS.map((action) => (
                    <option 
                      key={action.value} 
                      value={action.value}
                      style={{ color: '#ffffff', backgroundColor: '#0a0e27' }}
                    >
                      {action.label}
                    </option>
                  ))}
                </select>
                {formData.action && (
                  <p className="text-xs text-gray-400 mt-1">
                    {ACTIONS.find((a) => a.value === formData.action)?.description}
                  </p>
                )}
              </div>
              {formData.action === "webhook" && (
                <div>
                  <label className="block text-gray-300 mb-1">Webhook URL (JSON)</label>
                  <input
                    type="text"
                    value={formData.action_config}
                    onChange={(e) => setFormData({ ...formData, action_config: e.target.value })}
                    className="w-full px-3 py-2 bg-siem-bg border border-siem-border rounded text-white"
                    placeholder='{"url": "https://example.com/webhook"}'
                  />
                  <p className="text-xs text-gray-500 mt-1">
                    Enter JSON with "url" field: {"{"}"url": "https://..."{"}"}
                  </p>
                </div>
              )}
              <div className="flex items-center gap-2">
                <input
                  type="checkbox"
                  id="enabled"
                  checked={formData.enabled}
                  onChange={(e) => setFormData({ ...formData, enabled: e.target.checked })}
                  className="w-4 h-4"
                />
                <label htmlFor="enabled" className="text-gray-300">
                  Enabled
                </label>
              </div>
            </div>
            <div className="flex gap-3 mt-6">
              <button
                onClick={() => {
                  setShowCreateModal(false);
                  setEditingPlaybook(null);
                  resetForm();
                }}
                className="px-4 py-2 bg-gray-600 text-white rounded hover:bg-gray-700 transition-colors"
              >
                Cancel
              </button>
              <button
                onClick={editingPlaybook ? handleUpdate : handleCreate}
                className="px-4 py-2 bg-cyan-500 text-white rounded hover:bg-cyan-600 transition-colors"
              >
                {editingPlaybook ? "Update" : "Create"}
              </button>
            </div>
          </motion.div>
        </div>
      )}
    </div>
  );
}


