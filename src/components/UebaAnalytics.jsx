import { DoughnutChart } from "./Charts.jsx";
import Icon from "./Icon.jsx";
import { Fragment } from "react";
import {
  eventSeverity,
  filterRecords,
  firstValue,
  formatHour,
  formatNumber,
  numberValue,
  relativeTime,
  severityClass,
} from "../utils/dashboard.js";

const severityColors = {
  CRITICAL: "#ef4444",
  HIGH: "#f97316",
  MEDIUM: "#a855f7",
  LOW: "#3b82f6",
};

function UebaTable({ columns, rows, className = "", emptyMessage, loading }) {
  if (loading) return <div className="empty-state">Loading...</div>;
  if (!rows.length) return <div className="empty-state">{emptyMessage}</div>;
  return (
    <div className={`risk-list ${className}`}>
      <div className={`risk-row risk-header ${className}`}>
        {columns.map((column) => <div key={column}>{column}</div>)}
      </div>
      {rows.map((row, index) => (
        <div className={`risk-row ${className}`} key={index}>{row}</div>
      ))}
    </div>
  );
}

function UebaSection({ title, subtitle, children }) {
  return (
    <section className="risk-section">
      <div className="panel-title">{title}</div>
      {subtitle && <div className="panel-subtitle">{subtitle}</div>}
      {children}
    </section>
  );
}

function DetailButton({ onClick }) {
  return <button className="detail-open" type="button" onClick={onClick}>View Details</button>;
}

export default function UebaAnalytics({ data, query, range, onDetails }) {
  const anomalies = filterRecords(data.anomalies, query, range);
  const alerts = filterRecords(data.alerts, query, range);
  const profiles = filterRecords(data.profiles, query, range);
  const summary = data.summary || {};
  const distinctUsers = new Set(
    data.anomalies.map((anomaly) => firstValue(anomaly, ["user_id"], null))
      .filter((userId) => userId !== null && userId !== undefined),
  ).size;
  const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
  data.anomalies.forEach((anomaly) => {
    counts[eventSeverity(anomaly)] += 1;
  });
  const chartLabels = Object.keys(severityColors).filter((severity) => counts[severity] > 0);

  const metrics = data.loading
    ? [
      ["Behaviour Profiles", "--"],
      ["Total Anomalies", "--"],
      ["Anomalous Users", "--"],
      ["Critical Anomalies", "--"],
      ["Average Behaviour Score", "--"],
    ]
    : [
      ["Behaviour Profiles", firstValue(summary, ["total_profiles"], data.profiles.length)],
      ["Total Anomalies", firstValue(summary, ["total_anomalies"], data.anomalies.length)],
      ["Anomalous Users", distinctUsers],
      ["Critical Anomalies", firstValue(summary, ["critical_anomalies"], counts.CRITICAL)],
      ["Average Behaviour Score", summary.average_behaviour_score === undefined
        ? "--"
        : numberValue(summary.average_behaviour_score).toFixed(2)],
    ];

  return (
    <div className="card module show">
      <div className="module-top">
        <div className="module-icon"><Icon name="users" size={38} /></div>
        <div>
          <h2>User and Entity Behavior Analytics</h2>
          <p>Behaviour profiles, anomalies, and adaptive alerts</p>
        </div>
      </div>
      <div className="ueba-overview">
        {metrics.map(([label, value]) => (
          <div className="risk-box" key={label}>
            <span>{label}</span>
            <strong>{value === "--" ? value : formatNumber(value)}</strong>
          </div>
        ))}
      </div>

      <UebaSection title="Anomaly Severity Distribution" subtitle="Detected behavioural anomalies grouped by severity">
        {chartLabels.length === 0 ? (
          <div className="empty-state">No behavioural anomalies available to chart.</div>
        ) : (
          <div className="chart-container module-chart">
            <DoughnutChart
              labels={chartLabels}
              values={chartLabels.map((severity) => counts[severity])}
              colors={chartLabels.map((severity) => severityColors[severity])}
              cutout="65%"
            />
          </div>
        )}
      </UebaSection>

      <UebaSection title="Recent Behaviour Anomalies">
        <UebaTable
          className="risk-grid-6"
          columns={["Anomaly", "User", "DLP Event", "Score", "Severity", "Detected"]}
          loading={data.loading}
          emptyMessage="No behavioural anomalies detected."
          rows={anomalies.slice(0, 8).map((anomaly, anomalyIndex) => {
            const severity = eventSeverity(anomaly);
            const eventId = firstValue(anomaly, ["event_id"], null);
            const correlationId = firstValue(anomaly, ["correlation_id"], null);
            return (
              <Fragment key={`${anomaly.id}-${anomalyIndex}`}>
                <strong>{firstValue(anomaly, ["anomaly_type"], "UNKNOWN")}<small>{firstValue(anomaly, ["reason"], "No reason recorded")}</small>{correlationId && <small>Correlation: {correlationId}</small>}</strong>
                <span>{firstValue(anomaly, ["username"], `User ${firstValue(anomaly, ["user_id"], "Unknown")}`)}</span>
                <span>{eventId === null ? "Not linked" : `EVT-${eventId}`}</span>
                <span>{numberValue(anomaly.anomaly_score).toFixed(2)}</span>
                <span><span className={`badge ${severityClass(severity)}`}>{severity}</span></span>
                <span>{relativeTime(anomaly.detected_at)}<div className="detail-action"><DetailButton onClick={() => onDetails("uebaAnomalies", anomaly)} /></div></span>
              </Fragment>
            );
          })}
        />
      </UebaSection>

      <UebaSection title="UEBA Alerts">
        {data.loading ? <div className="empty-state">Loading...</div> : alerts.length === 0 ? (
          <div className="empty-state">No UEBA alerts found.</div>
        ) : (
          <div className="risk-list">
            {alerts.slice(0, 8).map((alert, index) => {
              const severity = eventSeverity(alert);
              return (
                <div className="risk-alert" key={`${firstValue(alert, ["id", "alert_id"], "alert")}-${index}`}>
                  <strong>{firstValue(alert, ["alert_type"], "UEBA_ALERT")} / {severity}</strong>
                  <div>{firstValue(alert, ["message"], "Behavioural anomaly detected")}</div>
                  <small>{firstValue(alert, ["username"], `User ${firstValue(alert, ["user_id"], "Unknown")}`)} · {firstValue(alert, ["status"], "OPEN")} · Score {numberValue(alert.risk_score).toFixed(2)} · {relativeTime(alert.created_at)}</small>
                </div>
              );
            })}
          </div>
        )}
      </UebaSection>

      <UebaSection title="Behaviour Profiles">
        <UebaTable
          className="risk-grid-11"
          columns={["User", "Department", "Baseline Events", "Average Volume", "Events / Day", "Normal Start", "Normal End", "Common Channel", "Common Destination", "Common Classification", "Last Updated"]}
          loading={data.loading}
          emptyMessage="No behaviour profiles have been generated yet."
          rows={profiles.slice(0, 8).map((profile, profileIndex) => (
            <Fragment key={`${profile.user_id}-${profileIndex}`}>
              <strong>{firstValue(profile, ["username"], `User ${firstValue(profile, ["user_id"], "Unknown")}`)}</strong>
              <span>{firstValue(profile, ["department"], "Unassigned")}</span>
              <span>{formatNumber(firstValue(profile, ["baseline_event_count"], null))}</span>
              <span>{numberValue(firstValue(profile, ["average_volume"], null)).toFixed(2)} MB</span>
              <span>{numberValue(firstValue(profile, ["average_events_per_day"], null)).toFixed(2)}</span>
              <span>{formatHour(firstValue(profile, ["normal_start_hour"], null))}</span>
              <span>{formatHour(firstValue(profile, ["normal_end_hour"], null))}</span>
              <span>{firstValue(profile, ["common_channel"], "Not recorded")}</span>
              <span>{firstValue(profile, ["common_destination"], "Not recorded")}</span>
              <span>{firstValue(profile, ["common_data_classification"], "Not recorded")}</span>
              <span>{relativeTime(profile.updated_at)}</span>
            </Fragment>
          ))}
        />
      </UebaSection>
    </div>
  );
}
