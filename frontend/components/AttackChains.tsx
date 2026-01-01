/**
 * Attack Chains Component
 * Displays correlated attack chains
 */
"use client";

import { useEffect, useState } from "react";
import { getAttackChains } from "@/services/api";

interface AttackChain {
  id: number;
  source_ip: string;
  username: string | null;
  attack_chain: string;
  risk_score: number;
  alert_ids: string | null;
  first_seen: string;
  last_seen: string;
  created_at: string;
}

export default function AttackChains() {
  const [chains, setChains] = useState<AttackChain[]>([]);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    const fetchChains = async () => {
      try {
        const response = await getAttackChains();
        // API returns array directly, not wrapped in data
        const chainsData = Array.isArray(response.data) ? response.data : (response.data?.data || []);
        setChains(chainsData);
      } catch (error) {
        console.error("Error fetching attack chains:", error);
        setChains([]);
      } finally {
        setLoading(false);
      }
    };

    fetchChains();
    // Refresh every 30 seconds
    const interval = setInterval(fetchChains, 30000);
    return () => clearInterval(interval);
  }, []);

  const getRiskColor = (score: number): string => {
    if (score >= 80) return "text-red-400";
    if (score >= 60) return "text-orange-400";
    if (score >= 40) return "text-yellow-400";
    return "text-green-400";
  };

  const getRiskBgColor = (score: number): string => {
    if (score >= 80) return "bg-red-500/20 border-red-500/50";
    if (score >= 60) return "bg-orange-500/20 border-orange-500/50";
    if (score >= 40) return "bg-yellow-500/20 border-yellow-500/50";
    return "bg-green-500/20 border-green-500/50";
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

  if (loading) {
    return (
      <div className="bg-siem-card border border-siem-border rounded-lg p-6">
        <p className="text-gray-400">Loading attack chains...</p>
      </div>
    );
  }

  if (chains.length === 0) {
    return (
      <div className="bg-siem-card border border-siem-border rounded-lg p-6">
        <h3 className="text-lg font-bold text-white mb-4">🚨 Correlated Attacks</h3>
        <p className="text-gray-400">No attack chains detected</p>
      </div>
    );
  }

  return (
    <div className="bg-siem-card border border-siem-border rounded-lg overflow-hidden">
      <div className="px-6 py-4 border-b border-siem-border">
        <h3 className="text-lg font-bold text-white">🚨 Correlated Attacks</h3>
        <p className="text-sm text-gray-400 mt-1">Multi-stage attack chains detected</p>
      </div>
      <div className="divide-y divide-siem-border">
        {chains.map((chain) => (
          <div
            key={chain.id}
            className={`px-6 py-4 hover:bg-siem-border/50 transition-colors ${getRiskBgColor(chain.risk_score)} border-l-4 ${
              chain.risk_score >= 80
                ? "border-red-500"
                : chain.risk_score >= 60
                ? "border-orange-500"
                : chain.risk_score >= 40
                ? "border-yellow-500"
                : "border-green-500"
            }`}
          >
            <div className="flex items-start justify-between">
              <div className="flex-1">
                <div className="flex items-center gap-3 mb-2">
                  <span className="font-bold text-white text-lg">{chain.attack_chain}</span>
                  <span className={`text-sm font-bold ${getRiskColor(chain.risk_score)}`}>
                    Risk: {chain.risk_score}/100
                  </span>
                </div>
                <div className="flex items-center gap-4 text-sm text-gray-300">
                  <span className="font-mono">{chain.source_ip}</span>
                  {chain.username && (
                    <>
                      <span>•</span>
                      <span>User: {chain.username}</span>
                    </>
                  )}
                  <span>•</span>
                  <span>First: {formatDate(chain.first_seen)}</span>
                  <span>•</span>
                  <span>Last: {formatDate(chain.last_seen)}</span>
                </div>
                {chain.alert_ids && (
                  <div className="mt-2 text-xs text-gray-400">
                    Alert IDs: {chain.alert_ids}
                  </div>
                )}
              </div>
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}

