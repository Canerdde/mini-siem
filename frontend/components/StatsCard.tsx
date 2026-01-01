/**
 * Statistics Card Component with Animations
 */
"use client";

import CountUp from "react-countup";
import { motion } from "framer-motion";
import { useInView } from "framer-motion";
import { useRef, useState, useEffect } from "react";

interface StatsCardProps {
  title: string;
  value: number | string;
  subtitle?: string;
  trend?: "up" | "down" | "neutral";
  icon?: React.ReactNode;
  color?: "blue" | "red" | "green" | "yellow" | "purple";
  delay?: number;
}

export default function StatsCard({
  title,
  value,
  subtitle,
  trend,
  icon,
  color = "blue",
  delay = 0,
}: StatsCardProps) {
  const ref = useRef(null);
  const isInView = useInView(ref, { once: true, margin: "-100px" });
  const [previousValue, setPreviousValue] = useState(0);

  const colorClasses = {
    blue: "bg-blue-500/10 border-blue-500/50 text-blue-400",
    red: "bg-red-500/10 border-red-500/50 text-red-400",
    green: "bg-green-500/10 border-green-500/50 text-green-400",
    yellow: "bg-yellow-500/10 border-yellow-500/50 text-yellow-400",
    purple: "bg-purple-500/10 border-purple-500/50 text-purple-400",
  };

  // Convert value to number if it's a string
  const numericValue = typeof value === "string" ? parseFloat(value) || 0 : value;

  // Track previous value for smooth transitions
  useEffect(() => {
    if (isInView) {
      // On first view, start from 0
      if (previousValue === 0 && numericValue > 0) {
        setPreviousValue(0);
      } else if (numericValue !== previousValue) {
        // On subsequent updates, start from previous value
        setPreviousValue(numericValue);
      }
    }
  }, [numericValue, isInView, previousValue]);

  return (
    <motion.div
      ref={ref}
      initial={{ opacity: 0, y: 20 }}
      animate={isInView ? { opacity: 1, y: 0 } : { opacity: 0, y: 20 }}
      transition={{ duration: 0.5, delay }}
      className={`${colorClasses[color]} border rounded-lg p-6 shadow-lg backdrop-blur-sm`}
    >
      <div className="flex items-center justify-between">
        <div className="flex-1">
          <p className="text-sm font-medium opacity-70 mb-1">{title}</p>
          <p className="text-3xl font-bold">
            {isInView ? (
              <CountUp
                key={`${title}-${numericValue}`} // Re-animate when value changes
                start={previousValue}
                end={numericValue}
                duration={1.2}
                decimals={0}
                separator=","
                useEasing={true}
                enableScrollSpy={false}
              />
            ) : (
              "0"
            )}
          </p>
          {subtitle && (
            <p className="text-xs mt-2 opacity-60">{subtitle}</p>
          )}
        </div>
        {icon && (
          <motion.div
            initial={{ scale: 0 }}
            animate={isInView ? { scale: 1 } : { scale: 0 }}
            transition={{ duration: 0.3, delay: delay + 0.2 }}
            className="text-3xl opacity-50 ml-4"
          >
            {icon}
          </motion.div>
        )}
      </div>
      {trend && (
        <motion.div
          initial={{ opacity: 0 }}
          animate={isInView ? { opacity: 1 } : { opacity: 0 }}
          transition={{ duration: 0.3, delay: delay + 0.3 }}
          className="mt-2 text-xs"
        >
          {trend === "up" && "📈"}
          {trend === "down" && "📉"}
          {trend === "neutral" && "➡️"}
        </motion.div>
      )}
    </motion.div>
  );
}

