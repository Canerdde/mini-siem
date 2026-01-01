/**
 * Heatmap Component for Hourly Activity Visualization
 */
"use client";

import { motion } from "framer-motion";

interface HeatmapProps {
  hourlyData: number[];
  title?: string;
  maxValue?: number;
}

export default function Heatmap({
  hourlyData,
  title = "Hourly Activity Heatmap",
  maxValue,
}: HeatmapProps) {
  // Calculate max value if not provided
  const max = maxValue || Math.max(...hourlyData, 1);

  // Generate 24 hours of data (fill missing hours with 0)
  const hours = Array.from({ length: 24 }, (_, i) => ({
    hour: i,
    value: hourlyData[i] || 0,
  }));

  const getIntensity = (value: number) => {
    if (max === 0) return 0;
    return Math.min(value / max, 1);
  };

  const getColor = (intensity: number) => {
    // Red gradient: from transparent to full red
    const r = Math.floor(239 * intensity);
    const g = Math.floor(68 * (1 - intensity * 0.5));
    const b = Math.floor(68 * (1 - intensity * 0.5));
    return `rgb(${r}, ${g}, ${b})`;
  };

  return (
    <motion.div
      initial={{ opacity: 0, y: 20 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.5, delay: 0.3 }}
      className="bg-siem-card border border-siem-border rounded-lg p-6"
    >
      <div className="mb-4">
        <h3 className="text-lg font-semibold text-white">{title}</h3>
        <p className="text-sm text-gray-400 mt-1">
          Activity intensity by hour (last 24 hours)
        </p>
      </div>

      <div className="grid grid-cols-12 gap-1 mb-4">
        {hours.map((item, index) => {
          const intensity = getIntensity(item.value);
          const color = getColor(intensity);

          return (
            <motion.div
              key={index}
              initial={{ scale: 0, opacity: 0 }}
              animate={{ scale: 1, opacity: 1 }}
              transition={{
                duration: 0.2,
                delay: index * 0.01,
              }}
              className="h-8 rounded cursor-pointer group relative"
              style={{
                backgroundColor: color,
                border: intensity > 0.3 ? "1px solid rgba(255,255,255,0.2)" : "none",
              }}
              title={`Hour ${item.hour}:00 - ${item.value} events`}
            >
              {/* Tooltip on hover */}
              <div className="absolute bottom-full left-1/2 transform -translate-x-1/2 mb-2 hidden group-hover:block z-10">
                <div className="bg-siem-dark border border-siem-border rounded px-3 py-2 text-xs whitespace-nowrap shadow-lg">
                  <div className="font-semibold text-white">
                    {item.hour}:00 - {item.hour + 1}:00
                  </div>
                  <div className="text-cyan-400 mt-1">
                    {item.value} {item.value === 1 ? "event" : "events"}
                  </div>
                </div>
              </div>
            </motion.div>
          );
        })}
      </div>

      {/* Legend */}
      <div className="flex items-center justify-between text-xs text-gray-400">
        <div className="flex items-center gap-2">
          <span>Less</span>
          <div className="flex gap-1">
            {[0, 0.25, 0.5, 0.75, 1].map((intensity) => (
              <div
                key={intensity}
                className="w-4 h-4 rounded"
                style={{ backgroundColor: getColor(intensity) }}
              />
            ))}
          </div>
          <span>More</span>
        </div>
        <div className="text-right">
          <span className="text-cyan-400 font-semibold">
            Peak: {max} events
          </span>
        </div>
      </div>

      {/* Hour labels */}
      <div className="grid grid-cols-12 gap-1 mt-2 text-xs text-gray-500">
        {[0, 6, 12, 18].map((hour) => (
          <div
            key={hour}
            className="text-center"
            style={{ gridColumn: `span ${hour === 0 ? 1 : 3}` }}
          >
            {hour}:00
          </div>
        ))}
      </div>
    </motion.div>
  );
}

