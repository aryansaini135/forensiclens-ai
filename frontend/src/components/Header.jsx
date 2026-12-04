import { Activity, RefreshCw, ShieldCheck, AlertTriangle } from "lucide-react";
import { API_BASE_URL } from "../api/client";

export default function Header({ health, healthLoading, onRefreshHealth }) {
  const isOnline = health?.status === "ok";

  return (
    <header className="topbar">
      <div className="topbar-inner">
        <div className="brand">
          <div className="brand-icon" aria-hidden="true">
            <ShieldCheck size={22} />
          </div>
          <div>
            <h1>ForensicLens AI</h1>
            <p>AI for Forensic Science • Digital Evidence &amp; Tamper Triage</p>
          </div>
        </div>

        <div className="topbar-status">
          <div className="api-pill" title="Configured via VITE_API_URL">
            <span className="api-label">API</span>
            <code>{API_BASE_URL}</code>
          </div>

          <div className={`health-pill ${isOnline ? "online" : "offline"}`}>
            {isOnline ? <Activity size={15} /> : <AlertTriangle size={15} />}
            <span>
              {healthLoading
                ? "Checking..."
                : isOnline
                ? `Backend Online • v${health.version}`
                : "Backend Offline"}
            </span>
            <button
              type="button"
              className="icon-btn"
              onClick={onRefreshHealth}
              title="Re-check backend /health"
              aria-label="Re-check backend health"
            >
              <RefreshCw size={14} className={healthLoading ? "spin" : ""} />
            </button>
          </div>
        </div>
      </div>
    </header>
  );
}
