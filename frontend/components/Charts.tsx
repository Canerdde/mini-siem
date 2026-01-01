/**
 * Charts Component for Dashboard with Animations
 */
"use client";

import {
  LineChart,
  Line,
  BarChart,
  Bar,
  PieChart,
  Pie,
  Cell,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  Legend,
  ResponsiveContainer,
} from "recharts";
import { motion } from "framer-motion";

interface ChartsProps {
  dashboardData: any;
  timelineData?: any;
}

const COLORS = ["#ef4444", "#f59e0b", "#eab308", "#3b82f6", "#8b5cf6", "#ec4899"];

// Custom tooltip for dark theme
const CustomTooltip = ({ active, payload, label }: any) => {
  if (active && payload && payload.length) {
    return (
      <div className="bg-siem-card border border-siem-border rounded-lg p-3 shadow-xl">
        <p className="text-sm text-gray-300 mb-2">{label}</p>
        {payload.map((entry: any, index: number) => (
          <p key={index} className="text-sm" style={{ color: entry.color }}>
            {`${entry.name}: ${entry.value}`}
          </p>
        ))}
      </div>
    );
  }
  return null;
};

export default function Charts({ dashboardData, timelineData }: ChartsProps) {
  // Prepare severity distribution data
  const severityData = dashboardData?.severity_distribution
    ? Object.entries(dashboardData.severity_distribution)
        .filter(([_, value]) => (value as number) > 0)
        .map(([key, value]) => ({
          name: key.charAt(0).toUpperCase() + key.slice(1),
          value: value as number,
        }))
    : [];

  // Prepare threat distribution data
  const threatData = dashboardData?.threat_distribution
    ? Object.entries(dashboardData.threat_distribution)
        .map(([key, value]) => ({
          name: key
            .split("_")
            .map((w) => w.charAt(0).toUpperCase() + w.slice(1))
            .join(" "),
          value: value as number,
        }))
        .sort((a, b) => b.value - a.value)
        .slice(0, 8) // Top 8 threats
    : [];

  // Prepare timeline data
  const timeline = timelineData?.logs_timeline || [];
  const alertsTimeline = timelineData?.alerts_timeline || [];

  // Combine timeline data
  const combinedTimeline = timeline.map((logItem: any, index: number) => {
    const alertItem = alertsTimeline[index] || { count: 0 };
    return {
      time: logItem.time
        ? new Date(logItem.time).toLocaleTimeString("en-US", {
            hour: "2-digit",
            minute: "2-digit",
          })
        : `Hour ${index}`,
      logs: logItem.count || 0,
      alerts: alertItem.count || 0,
    };
  });

  return (
    <div className="grid grid-cols-1 lg:grid-cols-2 gap-6 mt-6">
      {/* Timeline Chart */}
      <motion.div
        initial={{ opacity: 0, y: 20 }}
        animate={{ opacity: 1, y: 0 }}
        transition={{ duration: 0.5 }}
        className="bg-siem-card border border-siem-border rounded-lg p-6"
      >
        <h3 className="text-lg font-semibold text-white mb-4">
          Activity Timeline (24h)
        </h3>
        <ResponsiveContainer width="100%" height={300}>
          <LineChart data={combinedTimeline}>
            <CartesianGrid strokeDasharray="3 3" stroke="#2a2f4a" />
            <XAxis
              dataKey="time"
              stroke="#9ca3af"
              tick={{ fill: "#9ca3af", fontSize: 12 }}
              angle={-45}
              textAnchor="end"
              height={80}
            />
            <YAxis stroke="#9ca3af" tick={{ fill: "#9ca3af", fontSize: 12 }} />
            <Tooltip content={<CustomTooltip />} />
            <Legend
              wrapperStyle={{ color: "#9ca3af" }}
              iconType="line"
            />
            <Line
              type="monotone"
              dataKey="logs"
              stroke="#00f5ff"
              strokeWidth={2}
              name="Logs"
              dot={{ fill: "#00f5ff", r: 3 }}
              activeDot={{ r: 5 }}
            />
            <Line
              type="monotone"
              dataKey="alerts"
              stroke="#ef4444"
              strokeWidth={2}
              name="Alerts"
              dot={{ fill: "#ef4444", r: 3 }}
              activeDot={{ r: 5 }}
            />
          </LineChart>
        </ResponsiveContainer>
      </motion.div>

      {/* Severity Distribution Pie Chart */}
      <motion.div
        initial={{ opacity: 0, y: 20 }}
        animate={{ opacity: 1, y: 0 }}
        transition={{ duration: 0.5, delay: 0.1 }}
        className="bg-siem-card border border-siem-border rounded-lg p-6"
      >
        <h3 className="text-lg font-semibold text-white mb-4">
          Alert Severity Distribution
        </h3>
        <ResponsiveContainer width="100%" height={300}>
          <PieChart>
            <Pie
              data={severityData}
              cx="50%"
              cy="50%"
              labelLine={false}
              label={({ name, percent }) =>
                `${name}: ${(percent * 100).toFixed(0)}%`
              }
              outerRadius={90}
              fill="#8884d8"
              dataKey="value"
            >
              {severityData.map((entry, index) => (
                <Cell
                  key={`cell-${index}`}
                  fill={COLORS[index % COLORS.length]}
                />
              ))}
            </Pie>
            <Tooltip content={<CustomTooltip />} />
          </PieChart>
        </ResponsiveContainer>
        {severityData.length === 0 && (
          <div className="flex items-center justify-center h-full text-gray-400">
            No severity data available
          </div>
        )}
      </motion.div>

      {/* Threat Type Bar Chart */}
      <motion.div
        initial={{ opacity: 0, y: 20 }}
        animate={{ opacity: 1, y: 0 }}
        transition={{ duration: 0.5, delay: 0.2 }}
        className="bg-siem-card border border-siem-border rounded-lg p-6 lg:col-span-2"
      >
        <h3 className="text-lg font-semibold text-white mb-4">
          Top Threat Types
        </h3>
        <ResponsiveContainer width="100%" height={300}>
          <BarChart data={threatData}>
            <CartesianGrid strokeDasharray="3 3" stroke="#2a2f4a" />
            <XAxis
              dataKey="name"
              stroke="#9ca3af"
              tick={{ fill: "#9ca3af", fontSize: 12 }}
              angle={-45}
              textAnchor="end"
              height={100}
            />
            <YAxis stroke="#9ca3af" tick={{ fill: "#9ca3af", fontSize: 12 }} />
            <Tooltip content={<CustomTooltip />} />
            <Bar
              dataKey="value"
              fill="#00f5ff"
              radius={[8, 8, 0, 0]}
              name="Count"
            >
              {threatData.map((entry, index) => (
                <Cell
                  key={`cell-${index}`}
                  fill={COLORS[index % COLORS.length]}
                />
              ))}
            </Bar>
          </BarChart>
        </ResponsiveContainer>
        {threatData.length === 0 && (
          <div className="flex items-center justify-center h-full text-gray-400">
            No threat data available
          </div>
        )}
      </motion.div>
    </div>
  );
}
