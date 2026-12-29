import { useEffect } from "react";
import Icon from "./Icon.jsx";
import { firstValue, numberValue, parseRiskReasons } from "../utils/dashboard.js";

function displayValue(value) {
  if (value === null || value === undefined || value === "") return null;
  if (typeof value === "object") return JSON.stringify(value);
  return String(value);
}

function DetailField({ label, value, wide = false }) {
  const formatted = displayValue(value);
  if (formatted === null) return null;
  return (
    <div className={`detail-field${wide ? " wide" : ""}`}>
      <span>{label}</span>
      <strong>{formatted}</strong>
    </div>
  );
}

function DetailSection({ title, subtitle, fields, children }) {
  if (!children && !fields.some(([, value]) => displayValue(value) !== null)) return null;
  return (
    <section className="risk-section">
      <div className="panel-title">{title}</div>
      {subtitle && <div className="panel-subtitle">{subtitle}</div>}
      {children || (
        <div className="detail-grid">
          {fields.map(([label, value, wide]) => (
            <DetailField key={label} label={label} value={value} wide={wide} />
          ))}
        </div>
      )}
    </section>
  );
}

function justificationText(record) {
  const action = String(record.risk_action || "").toUpperCase();
  if (action.includes("JUSTIF")) {
    return "Requires justification · no exception record in this dataset";
  }
  if (action.includes("CHALLENGE")) {
    return "Adaptive challenge · no exception record in this dataset";
  }
  return "No exception required for this action";
}

function CorrelatedEvents({ record }) {
  const events = record.related_events;
  if (!Array.isArray(events) || events.length === 0) {
    return <div className="detail-empty">This is a single-event detection. No correlated event chain was recorded.</div>;
  }
  return (
    <div className="chain">
      {events.map((event, index) => (
        <div key={`${event.event_id}-${index}`}>
          {index > 0 && <div className="chain-arrow">↓</div>}
          <div className="chain-step">
            <span className="chain-id">EVT-{event.event_id}</span>
            <span>{event.event_type || "UNKNOWN"}</span>
            <span className="badge badge-low">{event.channel || "n/a"}</span>
            <span className="chain-meta">{event.data_classification || "n/a"} · {numberValue(event.volume).toFixed(0)} MB · {event.action_taken || "n/a"}</span>
            <span className="chain-meta">{event.timestamp || ""}</span>
          </div>
        </div>
      ))}
    </div>
  );
}

function DetailContent({ kind, record, factorMetadata }) {
  if (!record) return <div className="detail-empty">No further detail is available for this record.</div>;

  if (kind === "riskScores") {
    const factors = Object.entries(record.factors || {}).map(([key, value]) => [
      factorMetadata?.factors?.[key]?.label || key.replace(/_/g, " ").replace(/\b\w/g, (letter) => letter.toUpperCase()),
      numberValue(value).toFixed(2),
    ]);
    return (
      <>
        <DetailSection title="Risk Decision" fields={[
          ["Risk Score", numberValue(record.total_risk_score).toFixed(2)],
          ["Risk Level", record.risk_level],
          ["Risk Action", record.risk_action],
          ["Enforcement Level", record.enforcement_level],
          ["Event Severity", record.severity],
          ["Data Classification", record.classification],
          ["Incident ID", record.incident_id],
          ["Event ID", record.event_id],
          ["Timestamp", record.created_at],
        ]} />
        <DetailSection title="Calculated Factors" subtitle="Every factor returned by /risk/scores" fields={factors} />
        <DetailSection title="Risk Reason" fields={[["Reason", parseRiskReasons(record.risk_reason), true]]} />
        <DetailSection title="Audit Evidence" subtitle="Enforcement metadata only. Inspected content is never returned by the API." fields={[
          ["Event ID", record.event_id],
          ["Rule ID", record.detection_rule],
          ["User", record.username],
          ["Department", record.department],
          ["Device", record.device_name],
          ["Device Trust", record.device_trust],
          ["Event Timestamp", record.event_timestamp],
          ["Channel", record.channel],
          ["Data Class", record.classification],
          ["Detector", record.event_type],
          ["Destination", record.destination],
          ["Action", record.action],
          ["Outcome", record.event_action],
          ["Risk Score", numberValue(record.total_risk_score).toFixed(2)],
          ["Incident ID", record.incident_id],
          ["Incident Status", record.incident_status],
          ["Correlation ID", record.correlation_id || "Not correlated"],
          ["Justification", justificationText(record)],
        ]} />
      </>
    );
  }

  if (kind === "riskAlerts") {
    return (
      <DetailSection title="Alert" fields={[
        ["Alert Type", record.alert_type],
        ["Severity", record.severity],
        ["Status", record.status],
        ["User ID", record.user_id],
        ["Risk Score", numberValue(record.total_risk_score).toFixed(2)],
        ["Risk Level", record.risk_level],
        ["Risk Action", record.risk_action],
        ["Enforcement Level", record.enforcement_level],
        ["Created At", record.created_at],
        ["Message", record.message, true],
      ]} />
    );
  }

  if (kind === "uebaAnomalies") {
    return (
      <>
        <DetailSection title="Anomaly" fields={[
          ["Anomaly Type", record.anomaly_type],
          ["Anomaly Score", numberValue(record.anomaly_score).toFixed(2)],
          ["Severity", record.severity],
          ["User", record.username],
          ["Department", record.department],
          ["Related DLP Event", record.event_id ? `EVT-${record.event_id}` : null],
          ["Detected At", record.detected_at],
          ["Correlation ID", record.correlation_id],
          ["Reason", record.reason, true],
        ]} />
        <DetailSection
          title="Correlated Transfer Chain"
          subtitle={record.correlation_id
            ? `${(record.related_event_ids || []).length} events correlated within ${record.correlation_window_minutes || 0} minutes under ${record.correlation_id}`
            : null}
          fields={[]}
        >
          <CorrelatedEvents record={record} />
        </DetailSection>
      </>
    );
  }

  if (kind === "incidents") {
    return (
      <DetailSection title="Incident" fields={[
        ["Incident ID", record.incident_id],
        ["Status", record.status],
        ["Severity", record.severity],
        ["Risk Score", numberValue(record.risk_score).toFixed(2)],
        ["Risk Level", record.risk_level],
        ["Risk Action", record.risk_action],
        ["Enforcement Level", record.enforcement_level],
        ["User", record.username],
        ["Department", record.department],
        ["Channel", record.channel],
        ["Destination", record.destination],
        ["Created At", record.created_at],
        ["Title", record.title, true],
      ]} />
    );
  }

  return <div className="detail-empty">No further detail is available for this record.</div>;
}

export default function DetailsModal({ detail, factorMetadata, onClose }) {
  useEffect(() => {
    if (!detail) return undefined;
    const previousOverflow = document.body.style.overflow;
    document.body.style.overflow = "hidden";
    const handleKeyDown = (event) => {
      if (event.key === "Escape") onClose();
    };
    document.addEventListener("keydown", handleKeyDown);
    return () => {
      document.body.style.overflow = previousOverflow;
      document.removeEventListener("keydown", handleKeyDown);
    };
  }, [detail, onClose]);

  if (!detail) return null;
  const { kind, record } = detail;
  const title = kind === "riskScores"
    ? `Risk Score #${record.id}`
    : kind === "riskAlerts"
      ? `${firstValue(record, ["alert_type", "type"], "Risk")} Alert`
      : kind === "uebaAnomalies"
        ? `${firstValue(record, ["anomaly_type"], "Behaviour")} Anomaly`
        : `Incident ${record.incident_id}`;
  const subtitle = kind === "riskScores"
    ? "Explainable risk breakdown and enforcement audit evidence"
    : kind === "riskAlerts"
      ? "Alert raised by the adaptive risk engine"
      : kind === "uebaAnomalies"
        ? record.username ? `Detected for ${record.username}` : "Behavioural anomaly"
        : "Active means status OPEN / ACTIVE / IN_PROGRESS / PENDING";

  return (
    <div className="detail-overlay" onMouseDown={(event) => {
      if (event.target === event.currentTarget) onClose();
    }}>
      <div className="card detail-panel" role="dialog" aria-modal="true" aria-labelledby="detailTitle">
        <div className="detail-head">
          <div>
            <h3 id="detailTitle">{title}</h3>
            <div className="panel-subtitle">{subtitle}</div>
          </div>
          <button className="detail-close" onClick={onClose} type="button" aria-label="Close details">
            <Icon name="x" size={15} />
          </button>
        </div>
        <DetailContent kind={kind} record={record} factorMetadata={factorMetadata} />
      </div>
    </div>
  );
}
