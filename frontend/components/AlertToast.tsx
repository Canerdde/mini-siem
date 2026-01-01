/**
 * Alert Toast Component for Real-Time Notifications
 */
import toast from "react-hot-toast";
import { Alert } from "@/types";

interface AlertToastProps {
  alert: Alert;
}

/**
 * Show a custom alert toast notification
 */
export const showAlertToast = (alert: Alert | any) => {
  // Determine color based on severity
  const getSeverityConfig = (severity: string) => {
    switch (severity?.toLowerCase()) {
      case "critical":
        return {
          bgColor: "bg-red-600",
          borderColor: "border-red-500",
          icon: "🚨",
          titleColor: "text-red-100",
        };
      case "high":
        return {
          bgColor: "bg-orange-500",
          borderColor: "border-orange-400",
          icon: "⚠️",
          titleColor: "text-orange-100",
        };
      case "medium":
        return {
          bgColor: "bg-yellow-500",
          borderColor: "border-yellow-400",
          icon: "⚡",
          titleColor: "text-yellow-100",
        };
      case "low":
        return {
          bgColor: "bg-blue-500",
          borderColor: "border-blue-400",
          icon: "ℹ️",
          titleColor: "text-blue-100",
        };
      default:
        return {
          bgColor: "bg-gray-600",
          borderColor: "border-gray-500",
          icon: "📢",
          titleColor: "text-gray-100",
        };
    }
  };

  const config = getSeverityConfig(alert.severity || "low");
  const threatType = alert.threat_type
    ?.split("_")
    .map((word: string) => word.charAt(0).toUpperCase() + word.slice(1))
    .join(" ") || "Security Alert";

  // Custom toast with alert details
  toast.custom(
    (t) => (
      <div
        className={`${config.bgColor} ${config.borderColor} border-2 text-white p-4 rounded-lg shadow-xl w-96 max-w-full transform transition-all duration-300 ${
          t.visible ? "translate-x-0 opacity-100" : "translate-x-full opacity-0"
        }`}
        onClick={() => toast.dismiss(t.id)}
      >
        <div className="flex items-start gap-3">
          <div className="text-2xl flex-shrink-0">{config.icon}</div>
          <div className="flex-1 min-w-0">
            <div className="flex items-center justify-between mb-1">
              <p className={`font-bold text-sm ${config.titleColor}`}>
                {threatType}
              </p>
              <button
                onClick={() => toast.dismiss(t.id)}
                className="text-white/70 hover:text-white transition-colors"
              >
                ✕
              </button>
            </div>
            <p className="text-sm text-white/90 line-clamp-2">
              {alert.title || alert.description || "New security alert detected"}
            </p>
            <div className="flex items-center gap-4 mt-2 text-xs text-white/80">
              {alert.source_ip && (
                <span className="font-mono">IP: {alert.source_ip}</span>
              )}
              {alert.affected_user && (
                <span>User: {alert.affected_user}</span>
              )}
            </div>
            {alert.timestamp && (
              <p className="text-xs text-white/60 mt-1">
                {new Date(alert.timestamp).toLocaleTimeString()}
              </p>
            )}
          </div>
        </div>
      </div>
    ),
    {
      duration: alert.severity?.toLowerCase() === "critical" ? 6000 : 5000,
      position: "top-right",
      id: `alert-${alert.id}`, // Unique ID to prevent duplicates
    }
  );
};

/**
 * Show a simple success toast
 */
export const showSuccessToast = (message: string) => {
  toast.success(message, {
    duration: 3000,
    position: "top-right",
  });
};

/**
 * Show a simple error toast
 */
export const showErrorToast = (message: string) => {
  toast.error(message, {
    duration: 4000,
    position: "top-right",
  });
};

/**
 * Show a simple info toast
 */
export const showInfoToast = (message: string) => {
  toast(message, {
    duration: 3000,
    position: "top-right",
    icon: "ℹ️",
  });
};

