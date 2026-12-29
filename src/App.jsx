import { useCallback, useEffect, useState } from "react";
import Sidebar from "./components/Sidebar.jsx";
import Topbar from "./components/Topbar.jsx";
import DashboardView from "./components/DashboardView.jsx";
import RiskAnalytics from "./components/RiskAnalytics.jsx";
import UebaAnalytics from "./components/UebaAnalytics.jsx";
import DetailsModal from "./components/DetailsModal.jsx";
import Icon from "./components/Icon.jsx";
import useDashboardData from "./hooks/useDashboardData.js";
import useRiskAnalyticsData from "./hooks/useRiskAnalyticsData.js";
import useUebaData from "./hooks/useUebaData.js";
import "./styles.css";

const descriptions = {
  Dashboard: "Unified visibility and control across your enterprise data.",
  "Risk Analytics": "Enterprise risk monitoring and analysis.",
  UEBA: "Behaviour profiles, anomalies, and adaptive alerts.",
};

function ApiMessages({ errors }) {
  if (!errors.length) return null;
  return (
    <div className="api-status" role="status" aria-live="polite">
      <Icon name="alert-triangle" />
      <div>
        <strong>Some dashboard data is unavailable.</strong>
        <ul>{errors.map((error) => <li key={error}>{error}</li>)}</ul>
      </div>
    </div>
  );
}

export default function App() {
  const [activeModule, setActiveModule] = useState("Dashboard");
  const [search, setSearch] = useState("");
  const [range, setRange] = useState("all");
  const [live, setLive] = useState(false);
  const [refreshKey, setRefreshKey] = useState(0);
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const [mobile, setMobile] = useState(false);
  const [detail, setDetail] = useState(null);
  const dashboardData = useDashboardData(refreshKey);
  const riskData = useRiskAnalyticsData(activeModule === "Risk Analytics", refreshKey);
  const uebaData = useUebaData(activeModule === "UEBA", refreshKey);

  useEffect(() => {
    const media = window.matchMedia("(max-width: 750px)");
    const updateMobile = () => setMobile(media.matches);
    updateMobile();
    media.addEventListener?.("change", updateMobile);
    return () => media.removeEventListener?.("change", updateMobile);
  }, []);

  useEffect(() => {
    if (!live) return undefined;
    const intervalId = window.setInterval(() => {
      setRefreshKey((key) => key + 1);
    }, 30000);
    return () => window.clearInterval(intervalId);
  }, [live]);

  const closeDetails = useCallback(() => setDetail(null), []);
  const showDetails = useCallback((kind, record) => setDetail({ kind, record }), []);
  const refresh = () => setRefreshKey((key) => key + 1);

  function navigate(module) {
    setActiveModule(module);
    setSidebarOpen(false);
  }

  const alertRecords = activeModule === "UEBA"
    ? uebaData.alerts
    : [...dashboardData.alerts, ...(activeModule === "Risk Analytics" ? riskData.alerts : [])];
  const uniqueAlerts = alertRecords.filter((alert, index, list) => (
    list.findIndex((entry) => (
      (entry.id ?? entry.alert_id ?? entry.created_at ?? index)
      === (alert.id ?? alert.alert_id ?? alert.created_at ?? index)
    )) === index
  ));
  const activeErrors = activeModule === "Risk Analytics"
    ? [...dashboardData.errors, ...riskData.errors]
    : activeModule === "UEBA"
      ? [...dashboardData.errors, ...uebaData.errors]
      : dashboardData.errors;
  const dashboardModule = activeModule === "Dashboard";
  const riskModule = activeModule === "Risk Analytics";
  const uebaModule = activeModule === "UEBA";
  const mainTitle = activeModule;
  const supportedModule = dashboardModule || riskModule || uebaModule;

  return (
    <>
      <Sidebar
        activeModule={activeModule}
        onNavigate={navigate}
        onClose={() => setSidebarOpen(false)}
        open={sidebarOpen}
      />
      <main className="main">
        <Topbar
          search={search}
          onSearch={setSearch}
          alerts={uniqueAlerts}
          mobile={mobile}
          onMenu={() => setSidebarOpen(true)}
        />
        <section className="content">
          <div className="page-header">
            <div>
              <div className="overline">SECURITY OPERATIONS</div>
              <h1 className="page-title">{mainTitle}</h1>
              <p className="page-description">
                {descriptions[activeModule] || "Operational visibility for your enterprise data protection."}
              </p>
            </div>
            <div className="actions">
              <label className="range-select-label">
                <span className="sr-only">Activity time range</span>
                <select className="btn range-select" value={range} onChange={(event) => setRange(event.target.value)}>
                  <option value="24h">Last 24 hours</option>
                  <option value="7d">Last 7 days</option>
                  <option value="30d">Last 30 days</option>
                  <option value="all">All time</option>
                </select>
              </label>
              <button
                className={`btn btn-primary${live ? " live-active" : ""}`}
                type="button"
                onClick={() => setLive((enabled) => !enabled)}
                aria-pressed={live}
              >
                <Icon name={live ? "activity" : "activity"} />
                {live ? "Live Monitoring" : "Live Monitor"}
              </button>
              <button className="btn refresh-btn" type="button" onClick={refresh} aria-label="Refresh dashboard data">
                <Icon name="refresh-cw" />
                Refresh
              </button>
            </div>
          </div>
          <ApiMessages errors={activeErrors} />
          {dashboardModule && (
            <DashboardView
              data={dashboardData}
              query={search}
              range={range}
              loading={dashboardData.loading}
            />
          )}
          {riskModule && (
            <RiskAnalytics
              data={riskData}
              query={search}
              range={range}
              onDetails={showDetails}
            />
          )}
          {uebaModule && (
            <UebaAnalytics
              data={uebaData}
              query={search}
              range={range}
              onDetails={showDetails}
            />
          )}
          {!supportedModule && (
            <div className="card module show module-placeholder">
              <div className="module-top">
                <div className="module-icon"><Icon name="shield" size={38} /></div>
                <div>
                  <h2>{activeModule}</h2>
                  <p>This module is ready for its own operational view.</p>
                </div>
              </div>
            </div>
          )}
        </section>
      </main>
      <DetailsModal
        detail={detail}
        factorMetadata={riskData.factorMetadata}
        onClose={closeDetails}
      />
    </>
  );
}
