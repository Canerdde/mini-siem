/**
 * API service for Mini SIEM Frontend
 */
import axios from "axios";

const api = axios.create({
  baseURL: process.env.NEXT_PUBLIC_API_BASE_URL || "http://localhost:8000/api/v1",
  timeout: 30000, // Increased timeout
});

// Add request interceptor for debugging
api.interceptors.request.use(
  (config) => {
    console.log(`API Request: ${config.method?.toUpperCase()} ${config.url}`);
    return config;
  },
  (error) => {
    console.error("API Request Error:", error);
    return Promise.reject(error);
  }
);

// Add response interceptor for debugging
api.interceptors.response.use(
  (response) => {
    console.log(`API Response: ${response.status} ${response.config.url}`);
    return response;
  },
  (error) => {
    console.error("API Response Error:", {
      url: error.config?.url,
      status: error.response?.status,
      message: error.message,
    });
    return Promise.reject(error);
  }
);

// Dashboard endpoints
export const getDashboard = () => api.get("/dashboard");
export const getThreatStatistics = () => api.get("/dashboard/threats");
export const getTimeline = (hours: number = 24) =>
  api.get(`/dashboard/timeline?hours=${hours}`);

// Alerts endpoints
export const getAlerts = (params?: {
  skip?: number;
  limit?: number;
  status?: string;
  severity?: string;
  threat_type?: string;
}) => api.get("/alerts", { params });

export const getAlert = (id: number) => api.get(`/alerts/${id}`);
export const updateAlert = (id: number, data: { 
  status?: string; 
  resolved_by?: string;
  assigned_to?: string;
  notes?: string;
}) =>
  api.patch(`/alerts/${id}`, data);

// Logs endpoints
export const getLogs = (params?: {
  q?: string;
  source_ip?: string;
  method?: string;
  status_code?: number;
  event_type?: string;
  username?: string;
  date_from?: string;
  date_to?: string;
  page?: number;
  limit?: number;
}) => api.get("/logs", { params });

export const exportLogsCSV = (params?: {
  q?: string;
  source_ip?: string;
  method?: string;
  status_code?: number;
  event_type?: string;
  username?: string;
  date_from?: string;
  date_to?: string;
}) => {
  const queryString = new URLSearchParams(
    Object.entries(params || {}).reduce((acc, [key, value]) => {
      if (value !== undefined && value !== null && value !== "") {
        acc[key] = String(value);
      }
      return acc;
    }, {} as Record<string, string>)
  ).toString();
  
  const url = `/logs/export${queryString ? `?${queryString}` : ""}`;
  window.open(
    `${process.env.NEXT_PUBLIC_API_BASE_URL || "http://localhost:8000/api/v1"}${url}`,
    "_blank"
  );
};

export const ingestLog = (logData: any) => api.post("/logs", logData);

// Health check
export const healthCheck = () => api.get("/health");

// Attack Chains endpoints
export const getAttackChains = (params?: { limit?: number; source_ip?: string }) =>
  api.get("/attack-chains", { params });

// MITRE ATT&CK endpoints
export const getMitreStatistics = () => api.get("/mitre/statistics");

// SOAR Playbook endpoints
export const getPlaybooks = (params?: { enabled?: boolean; trigger?: string }) =>
  api.get("/playbooks", { params });

export const getPlaybook = (id: number) => api.get(`/playbooks/${id}`);

export const createPlaybook = (data: {
  name: string;
  description?: string;
  trigger: string;
  severity?: string;
  action: string;
  action_config?: string;
  enabled?: boolean;
}) => api.post("/playbooks", data);

export const updatePlaybook = (id: number, data: {
  name?: string;
  description?: string;
  trigger?: string;
  severity?: string;
  action?: string;
  action_config?: string;
  enabled?: boolean;
}) => api.patch(`/playbooks/${id}`, data);

export const deletePlaybook = (id: number) => api.delete(`/playbooks/${id}`);

export default api;

