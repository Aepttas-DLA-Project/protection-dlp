import { ActivityChart, DoughnutChart } from "./Charts.jsx";
import Icon from "./Icon.jsx";
import {
  asArray,
  countDashboardRiskBands,
  eventColor,
  eventIcon,
  eventSeverity,
  filterRecords,
  firstValue,
  formatNumber,
  isActiveIncident,
  numberValue,
  relativeTime,
  riskScore,
  severityClass,
} from "../utils/dashboard.js";

function KpiCard({ icon, value, label, progress, change }) {
  return (
    <div className="card kpi">
      <div className="kpi-top">
        <div className="kpi-icon"><Icon name={icon} /></div>
        {change && <span className="change up">{change}</span>}
      </div>
      <div className="kpi-value">{value}</div>
      <div className="kpi-label">{label}</div>
      <div className="progress"><span style={{ width: `${Math.min(100, Math.max(0, numberValue(progress)))}%` }} /></div>
    </div>
  );
}

function PanelHeading({ title, subtitle }) {
  return (
    <div className="panel-header">
      <div>
        <div className="panel-title">{title}</div>
        <div className="panel-subtitle">{subtitle}</div>
      </div>
    </div>
  );
}

function summarySource(summary) {
  return summary?.data && typeof summary.data === "object" ? summary.data : summary || {};
}

function getActivityBuckets(events) {
  const buckets = [0, 0, 0, 0, 0, 0, 0];
  events.forEach((event) => {
    const timestamp = firstValue(event, [
      "created_at", "createdAt", "timestamp", "event_time", "eventTime", "time",
    ]);
    if (!timestamp) return;
    const date = new Date(timestamp);
    if (Number.isNaN(date.getTime())) return;
    buckets[Math.min(6, Math.floor(date.getHours() / 4))] += 1;
  });
  return buckets;
}

export default function DashboardView({ data, query, range, loading }) {
  const source = summarySource(data.summary);
  const activeIncidents = data.incidents.filter(isActiveIncident);
  const summaryIncidentCount = firstValue(source, [
    "active_incidents", "activeIncidents", "open_incidents", "openIncidents",
    "incident_count", "incidents",
  ]);
  const severityTotal = [
    ["critical", "critical_risks", "critical_count", "critical_incidents"],
    ["high", "high_risks", "high_count", "high_incidents"],
    ["medium", "medium_risks", "medium_count", "medium_incidents"],
    ["low", "low_risks", "low_count", "low_incidents"],
  ].reduce((total, keys) => total + numberValue(firstValue(source, keys, 0)), 0);
  const activeCount = data.loading && !data.summary
    ? NaN
    : activeIncidents.length
    ? new Set(activeIncidents.map((incident) => firstValue(incident, ["incident_id", "id"], incident))).size
    : summaryIncidentCount === null || Array.isArray(summaryIncidentCount)
      ? severityTotal
      : numberValue(summaryIncidentCount, NaN);
  const posture = firstValue(source, [
    "security_posture", "securityPosture", "posture", "security_score",
    "securityScore", "overall_score", "overallScore",
  ]);
  const endpoints = firstValue(source, [
    "protected_endpoints", "protectedEndpoints", "endpoint_count", "endpoints",
    "total_endpoints", "totalEndpoints",
  ]);
  const genaiBlocks = firstValue(source, [
    "genai_blocks", "genaiBlocks", "llm_blocks", "llmBlocks",
    "blocked_prompts", "blockedPrompts",
  ]);

  const filteredAlerts = filterRecords(data.alerts, query, range);
  const filteredIncidents = filterRecords(data.incidents, query, range);
  const riskCounts = countDashboardRiskBands(filteredIncidents.filter(isActiveIncident));
  const values = ["0-19", "20-39", "40-59", "60-79", "80-100"].map((key) => riskCounts[key]);
  const labels = ["0–19", "20–39", "40–59", "60–79", "80–100"];
  const colors = ["#3b82f6", "#eab308", "#f97316", "#a855f7", "#ef4444"];
  const activityEvents = filteredAlerts.slice(0, 8);

  return (
    <div id="dashboard">
      <div className="kpis">
        <KpiCard
          icon="shield-check"
          value={posture === null ? "--" : `${numberValue(posture).toFixed(1)}%`}
          label="Security Posture"
          progress={posture}
        />
        <KpiCard
          icon="monitor"
          value={endpoints === null ? "--" : formatNumber(endpoints)}
          label="Protected Endpoints"
          progress={0}
        />
        <KpiCard
          icon="alert-triangle"
          value={Number.isFinite(activeCount) ? formatNumber(activeCount) : loading ? "…" : "--"}
          label="Active Incidents"
          progress={Number.isFinite(activeCount) ? Math.min(100, activeCount * 5) : 0}
        />
        <KpiCard
          icon="bot"
          value={genaiBlocks === null ? "--" : formatNumber(genaiBlocks)}
          label="GenAI Blocks"
          progress={0}
        />
      </div>

      <div className="two-column">
        <div className="card panel">
          <PanelHeading title="DLP Activity" subtitle="Policy violations and enforcement events" />
          <div className="chart-container">
            <ActivityChart values={getActivityBuckets(filteredAlerts)} />
          </div>
        </div>
        <div className="card panel">
          <PanelHeading title="Risk Distribution" subtitle="Current incident severity" />
          <div className="chart-container">
            <DoughnutChart labels={labels} values={values} colors={colors} />
          </div>
        </div>
      </div>

      <div className="card events" id="recentEvents">
        <PanelHeading title="Recent Security Events" subtitle="Real-time policy enforcement activity" />
        {activityEvents.length === 0 ? (
          <div className="empty-state">{loading ? "Loading security events..." : "No security events are available for this filter."}</div>
        ) : activityEvents.map((event, index) => {
          const severity = eventSeverity(event);
          const title = firstValue(event, [
            "alert_type", "alertType", "event_type", "eventType", "title", "type",
          ], "Security Event");
          const detail = firstValue(event, [
            "message", "description", "detail", "reason",
          ], "Security event detected");
          const timestamp = firstValue(event, [
            "created_at", "createdAt", "timestamp", "event_time", "eventTime", "time",
          ]);
          return (
            <div className="event" key={`${firstValue(event, ["id", "alert_id"], title)}-${index}`}>
              <div className={`event-icon ${eventColor(event)}`}><Icon name={eventIcon(event)} /></div>
              <div className="event-info">
                <div className="event-title">{title}</div>
                <div className="event-detail">{detail}</div>
              </div>
              <span className={`badge ${severityClass(severity)}`}>{severity}</span>
              <span className="time">{relativeTime(timestamp)}</span>
            </div>
          );
        })}
      </div>
    </div>
  );
}
