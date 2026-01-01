"use client";

import { useEffect, useState } from "react";
import { getMitreStatistics } from "@/services/api";
import { motion } from "framer-motion";

interface MitreTechnique {
  mitre_id: string;
  name: string;
  tactic: string;
  count: number;
  description: string;
}

interface MitreStatistics {
  techniques: MitreTechnique[];
  tactics: Record<string, number>;
  total_mitre_alerts: number;
}

export default function MitreMatrix() {
  const [data, setData] = useState<MitreStatistics | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    const fetchData = async () => {
      try {
        setLoading(true);
        console.log("[MitreMatrix] Fetching MITRE statistics...");
        const response = await getMitreStatistics();
        console.log("[MitreMatrix] Response:", response.data);
        setData(response.data);
        setError(null);
      } catch (err: any) {
        console.error("[MitreMatrix] Error fetching MITRE statistics:", err);
        setError(err.response?.data?.detail || "Failed to load MITRE statistics");
      } finally {
        setLoading(false);
      }
    };

    fetchData();
    // Refresh every 30 seconds
    const interval = setInterval(fetchData, 30000);
    return () => clearInterval(interval);
  }, []);

  const getTacticColor = (tactic: string) => {
    const colors: Record<string, string> = {
      "Initial Access": "bg-red-500/20 border-red-500/50 text-red-400",
      "Execution": "bg-orange-500/20 border-orange-500/50 text-orange-400",
      "Credential Access": "bg-yellow-500/20 border-yellow-500/50 text-yellow-400",
      "Command and Control": "bg-purple-500/20 border-purple-500/50 text-purple-400",
      "Impact": "bg-pink-500/20 border-pink-500/50 text-pink-400",
      "Privilege Escalation": "bg-blue-500/20 border-blue-500/50 text-blue-400",
    };
    return colors[tactic] || "bg-gray-500/20 border-gray-500/50 text-gray-400";
  };

  if (loading && !data) {
    return (
      <div className="bg-siem-card border border-siem-border rounded-lg p-6 text-center">
        <p className="text-gray-400">Loading MITRE ATT&CK statistics...</p>
      </div>
    );
  }

  if (error) {
    return (
      <div className="bg-siem-card border border-red-500/50 rounded-lg p-6 text-center">
        <p className="text-red-400">{error}</p>
      </div>
    );
  }

  if (!data || data.techniques.length === 0) {
    return (
      <div className="bg-siem-card border border-siem-border rounded-lg p-6 text-center">
        <p className="text-gray-400">No MITRE ATT&CK techniques detected yet.</p>
      </div>
    );
  }

  return (
    <motion.div
      initial={{ opacity: 0, y: 20 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.5 }}
      className="bg-siem-card border border-siem-border rounded-lg p-6"
    >
      <div className="mb-6">
        <h3 className="text-xl font-bold text-white mb-2 flex items-center gap-2">
          🎯 MITRE ATT&CK Framework
        </h3>
        <p className="text-sm text-gray-400">
          Total MITRE-mapped alerts: <span className="text-cyan-400 font-semibold">{data.total_mitre_alerts}</span>
        </p>
      </div>

      {/* Tactic Distribution */}
      {Object.keys(data.tactics).length > 0 && (
        <div className="mb-6">
          <h4 className="text-lg font-semibold text-white mb-3">Tactic Distribution</h4>
          <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-4 gap-3">
            {Object.entries(data.tactics).map(([tactic, count]) => (
              <div
                key={tactic}
                className={`${getTacticColor(tactic)} border rounded-lg p-3 text-center`}
              >
                <p className="text-xs font-medium mb-1">{tactic}</p>
                <p className="text-lg font-bold">{count}</p>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Technique Matrix */}
      <div>
        <h4 className="text-lg font-semibold text-white mb-3">Techniques Detected</h4>
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
          {data.techniques.map((technique, index) => (
            <motion.div
              key={technique.mitre_id}
              initial={{ opacity: 0, scale: 0.9 }}
              animate={{ opacity: 1, scale: 1 }}
              transition={{ delay: index * 0.1 }}
              className="bg-siem-dark border border-siem-border rounded-lg p-4 hover:border-cyan-500/50 transition-colors"
            >
              <div className="flex items-start justify-between mb-2">
                <div>
                  <p className="font-bold text-cyan-400 text-lg">{technique.mitre_id}</p>
                  <p className="text-white font-semibold text-sm mt-1">{technique.name}</p>
                </div>
                <div className="text-right">
                  <p className="text-2xl font-bold text-white">{technique.count}</p>
                  <p className="text-xs text-gray-400">alerts</p>
                </div>
              </div>
              <div className="mt-2">
                <span className={`inline-block px-2 py-1 text-xs rounded ${getTacticColor(technique.tactic)}`}>
                  {technique.tactic}
                </span>
              </div>
              {technique.description && (
                <p className="text-xs text-gray-400 mt-2 line-clamp-2">{technique.description}</p>
              )}
            </motion.div>
          ))}
        </div>
      </div>
    </motion.div>
  );
}

