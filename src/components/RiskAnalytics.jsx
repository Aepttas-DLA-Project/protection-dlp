import { DoughnutChart } from "./Charts.jsx";
import Icon from "./Icon.jsx";
import { Fragment } from "react";
import {
  countScoresByBand,
  filterRecords,
  firstValue,
  formatNumber,
  numberValue,
  relativeTime,
} from "../utils/dashboard.js";

const fixedBands = [
  { range: "0-19", min: 0 },
  { range: "20-39", min: 20 },
  { range: "40-59", min: 40 },
  { range: "60-79", min: 60 },
  { range: "80-100", min: 80 },
];

function ModuleHeading({ icon, title, description }) {
  return (
    <div className="module-top">
      <div className="module-icon"><Icon name={icon} size={38} /></div>
      <div>
        <h2>{title}</h2>
        <p>{description}</p>
      </div>
    </div>
  );
}

function RiskSection({ title, subtitle, children }) {
  return (
    <section className="risk-section">
      <div className="panel-title">{title}</div>
      {subtitle && <div className="panel-subtitle">{subtitle}</div>}
      {children}
    </section>
  );
}

function RiskOverview({ incidents, summary, loading }) {
  const active = incidents.filter((incident) => {
    const status = String(firstValue(incident, ["status", "state"], "OPEN")).toUpperCase();
    return ["OPEN", "ACTIVE", "OPENED", "IN_PROGRESS", "PENDING"].includes(status);
  });
  const average = firstValue(summary, ["average_risk_score", "averageRiskScore"]);
  const maximum = firstValue(summary, ["maximum_risk_score", "maximumRiskScore"]);
  const metrics = [
    ["Active Incidents", loading ? "--" : firstValue(summary, ["active_incidents"], active.length)],
    ["Average Risk", loading || average === null ? "--" : numberValue(average).toFixed(2)],
    ["Maximum Risk", loading || maximum === null ? "--" : numberValue(maximum).toFixed(2)],
  ];

  return (
    <div className="risk-overview">
      {metrics.map(([label, value]) => (
        <div className="risk-box" key={label}><span>{label}</span><strong>{value === "--" ? value : formatNumber(value)}</strong></div>
      ))}
    </div>
  );
}

function Table({ className = "", columns, rows, emptyMessage, loading, rowKey }) {
  if (loading) return <div className="empty-state">Loading...</div>;
  if (!rows.length) return <div className="empty-state">{emptyMessage}</div>;
  return (
    <div className={`risk-list ${className}`}>
      <div className={`risk-row risk-header${className ? ` ${className}` : ""}`}>
        {columns.map((column) => <div key={column}>{column}</div>)}
      </div>
      {rows.map((row, index) => (
        <div className={`risk-row${className ? ` ${className}` : ""}`} key={rowKey ? rowKey(row, index) : index}>
          {row}
        </div>
      ))}
    </div>
  );
}

function DetailButton({ onClick }) {
  return <button className="detail-open" type="button" onClick={onClick}>View Details</button>;
}

function AlertCards({ records, onDetails, kind, loading, emptyMessage }) {
  if (loading) return <div className="empty-state">Loading...</div>;
  if (!records.length) return <div className="empty-state">{emptyMessage}</div>;
  return (
    <div className="risk-list">
      {records.slice(0, 8).map((alert, index) => (
        <div className="risk-alert" key={`${firstValue(alert, ["id", "alert_id"], "alert")}-${index}`}>
          <strong>{firstValue(alert, ["alert_type", "alertType", "type"], "RISK_ALERT")} / {firstValue(alert, ["risk_level", "severity"], "MONITOR")}</strong>
          <div>{firstValue(alert, ["message", "risk_reason", "description"], "Risk event detected")}</div>
          <small>{firstValue(alert, ["status"], "OPEN")} · {relativeTime(firstValue(alert, ["created_at", "createdAt"]))}</small>
          {kind && <div className="detail-action"><DetailButton onClick={() => onDetails(kind, alert)} /></div>}
        </div>
      ))}
    </div>
  );
}

export default function RiskAnalytics({ data, query, range, onDetails }) {
  const metadata = data.factorMetadata || {};
  const bands = Array.isArray(metadata.action_bands) && metadata.action_bands.length
    ? metadata.action_bands
    : [];
  const bandDefinitions = bands.length ? bands : fixedBands;
  const filteredScores = filterRecords(data.scores, query, range);
  const filteredIncidents = filterRecords(data.incidents, query, range);
  const filteredDepartments = filterRecords(data.departments, query, range);
  const filteredUsers = filterRecords(data.highRiskUsers, query, range);
  const filteredAlerts = filterRecords(data.alerts, query, range);
  const counts = countScoresByBand(data.scores, bandDefinitions);
  const colors = ["#3b82f6", "#eab308", "#f97316", "#a855f7", "#ef4444"];
  const factorSource = data.scores[0]?.factors || {};
  const factorMetadata = metadata.factors || {};
  const factorKeys = Object.keys(factorMetadata).length
    ? Object.keys(factorMetadata)
    : Object.keys(factorSource);

  return (
    <div className="card module show">
      <ModuleHeading icon="activity" title="Risk Analytics" description="Enterprise risk monitoring and analysis" />
      <RiskOverview incidents={data.incidents} summary={data.summary || {}} loading={data.loading} />

      <RiskSection title="Risk Score Distribution" subtitle="Based on AepttasShield rulebook ranges">
        <div className="chart-container module-chart">
          <DoughnutChart
            labels={bandDefinitions.map((band) => band.range)}
            values={bandDefinitions.map((band) => counts[band.range] || 0)}
            colors={colors.slice(0, bandDefinitions.length)}
            cutout="65%"
          />
        </div>
      </RiskSection>

      <RiskSection title="Latest Risk Factors" subtitle="Calculated factors for the most recent risk score">
        {factorKeys.length === 0 ? <div className="empty-state">No risk-factor data available.</div> : (
          <div className="risk-factor-grid">
            {factorKeys.map((key) => {
              const info = factorMetadata[key] || {};
              const value = numberValue(factorSource[key], NaN);
              const supporting = info.weighted === false;
              return (
                <div className={`risk-factor${supporting ? " supporting" : ""}`} key={key}>
                  <span>{info.label || key}</span>
                  <strong>{Number.isFinite(value) ? value.toFixed(2) : "--"}</strong>
                  <em>{supporting ? "SUPPORTING · NOT WEIGHTED" : `WEIGHT ${(numberValue(info.weight) * 100).toFixed(0)}%`}</em>
                </div>
              );
            })}
          </div>
        )}
      </RiskSection>

      <RiskSection title="Enforcement Action Bands" subtitle="Adaptive risk model: score band to enforcement action and L0-L5 level">
        {!bands.length ? <div className="empty-state">No enforcement band data available.</div> : (
          <Table
            className="risk-grid-6"
            columns={["Score Band", "Risk Level", "Enforcement Action", "Level", "Meaning", "Scores"]}
            loading={data.loading}
            emptyMessage="No enforcement bands match this filter."
            rows={bands.map((band) => (
              <Fragment key={band.range}>
                <strong>{band.range}</strong><span>{band.level || ""}</span><span>{band.action || ""}</span>
                <span>{band.enforcement_level || ""}</span>
                <span>{(metadata.enforcement_levels || {})[band.enforcement_level] || ""}</span>
                <span>{formatNumber(counts[band.range] || 0)}</span>
              </Fragment>
            ))}
          />
        )}
      </RiskSection>

      <RiskSection title="Department Risk">
        <Table
          className="risk-grid-6"
          columns={["Department", "Incidents", "Score Evaluations", "Average", "Maximum", "Risk Level / Action"]}
          loading={data.loading}
          emptyMessage="No department risk data available."
          rows={filteredDepartments.map((department, departmentIndex) => {
            const incidents = numberValue(department.incident_count);
            return (
              <Fragment key={`${department.department}-${departmentIndex}`}>
                <strong>{firstValue(department, ["department"], "Unknown")}</strong>
                <span>{formatNumber(incidents)}</span>
                <span>{formatNumber(firstValue(department, ["risk_score_evaluations"], incidents))}</span>
                <span>{numberValue(department.average_risk).toFixed(2)}</span>
                <span>{numberValue(department.max_risk).toFixed(2)}</span>
                <span>{firstValue(department, ["risk_level"], "LOW")} · {firstValue(department, ["risk_action"], "MONITOR")}</span>
              </Fragment>
            );
          })}
        />
      </RiskSection>

      <RiskSection title="High-Risk Users">
        <Table
          className="risk-grid-7"
          columns={["User", "Department", "Average", "Maximum", "Incidents", "Score Evaluations", "Risk Level / Action"]}
          loading={data.loading}
          emptyMessage="No high-risk users found."
          rows={filteredUsers.map((user, userIndex) => {
            const incidents = numberValue(user.incident_count);
            return (
              <Fragment key={`${user.user_id}-${userIndex}`}>
                <strong>{firstValue(user, ["username"], `User ${firstValue(user, ["user_id"], "Unknown")}`)}</strong>
                <span>{firstValue(user, ["department"], "Unassigned")}</span>
                <span>{numberValue(user.average_risk).toFixed(2)}</span>
                <span>{numberValue(user.max_risk).toFixed(2)}</span>
                <span>{formatNumber(incidents)}</span>
                <span>{formatNumber(firstValue(user, ["risk_score_evaluations"], incidents))}</span>
                <span>{firstValue(user, ["risk_level"], "LOW")} · {firstValue(user, ["risk_action"], "MONITOR")}</span>
              </Fragment>
            );
          })}
        />
      </RiskSection>

      <RiskSection title="Recent Risk Alerts">
        <AlertCards
          records={filteredAlerts}
          onDetails={onDetails}
          kind="riskAlerts"
          loading={data.loading}
          emptyMessage="No recent risk alerts."
        />
      </RiskSection>

      <RiskSection
        title="Recent Incidents"
        subtitle="Active means status OPEN / ACTIVE / IN_PROGRESS / PENDING. Totals count every incident in the dataset."
      >
        <Table
          className="risk-grid-5"
          columns={["Incident", "Status", "Risk Score", "Risk Level", "Created"]}
          loading={data.loading}
          emptyMessage="No recent incidents found."
          rows={filteredIncidents.slice(0, 8).map((incident) => (
            <Fragment key={incident.incident_id}>
              <strong>{firstValue(incident, ["title"], `Incident ${incident.incident_id}`)}<small>{firstValue(incident, ["username"], `User ${incident.user_id}`)}</small></strong>
              <span>{firstValue(incident, ["status"], "OPEN")}</span>
              <span>{numberValue(incident.risk_score).toFixed(2)}</span>
              <span>{firstValue(incident, ["risk_level"], "MONITOR")}</span>
              <span>{relativeTime(incident.created_at)}<div className="detail-action"><DetailButton onClick={() => onDetails("incidents", incident)} /></div></span>
            </Fragment>
          ))}
        />
      </RiskSection>

      <RiskSection
        title="Latest Risk Scores"
        subtitle="Every scored evaluation. Multiple scores may reference the same incident."
      >
        <Table
          className="risk-grid-6"
          columns={["Score", "Risk Level", "Risk Action", "User", "Timestamp", ""]}
          loading={data.loading}
          emptyMessage="No risk scores found."
          rows={filteredScores.slice(0, 8).map((score, scoreIndex) => (
            <Fragment key={`${score.id}-${scoreIndex}`}>
              <strong>{numberValue(firstValue(score, ["total_risk_score", "totalRiskScore", "risk_score", "riskScore", "score"])).toFixed(2)}</strong>
              <span>{firstValue(score, ["risk_level"], "LOW")}</span>
              <span>{firstValue(score, ["risk_action"], "MONITOR")}</span>
              <span>{firstValue(score, ["username", "user_id"], "Unknown")}</span>
              <span>{relativeTime(score.created_at)}</span>
              <DetailButton onClick={() => onDetails("riskScores", score)} />
            </Fragment>
          ))}
        />
      </RiskSection>
    </div>
  );
}
