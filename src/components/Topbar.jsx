import { useState } from "react";
import Icon from "./Icon.jsx";
import { eventSeverity, firstValue, relativeTime, severityClass } from "../utils/dashboard.js";

function HelpDialog({ onClose }) {
  return (
    <div className="popover-backdrop" onMouseDown={(event) => {
      if (event.target === event.currentTarget) onClose();
    }}>
      <section className="help-dialog card" role="dialog" aria-modal="true" aria-labelledby="help-title">
        <div className="detail-head">
          <div>
            <h3 id="help-title">Dashboard help</h3>
            <div className="panel-subtitle">About this security operations view</div>
          </div>
          <button className="detail-close" type="button" onClick={onClose} aria-label="Close help">
            <Icon name="x" size={15} />
          </button>
        </div>
        <p>Dashboard values and activity are loaded from the connected AepttasShield FastAPI service.</p>
        <p>Use search to filter the visible records, the time range to limit dated activity, and Live Monitor to refresh automatically.</p>
        <p>For API availability, check that the existing FastAPI service is running.</p>
      </section>
    </div>
  );
}

export default function Topbar({
  search,
  onSearch,
  alerts,
  onMenu,
  mobile,
}) {
  const [showHelp, setShowHelp] = useState(false);
  const [showNotifications, setShowNotifications] = useState(false);
  const unreadCount = alerts.filter((alert) => {
    const status = String(firstValue(alert, ["status", "state"], "OPEN")).toUpperCase();
    return status === "OPEN" || status === "ACTIVE";
  }).length;

  return (
    <>
      <header className="topbar">
        {mobile && (
          <button className="icon-btn menu-btn" type="button" aria-label="Open navigation" onClick={onMenu}>
            <Icon name="menu" />
          </button>
        )}
        <label className="search">
          <Icon name="search" />
          <input
            type="search"
            placeholder="Search events, users, devices..."
            aria-label="Search events, users, and devices"
            value={search}
            onChange={(event) => onSearch(event.target.value)}
          />
        </label>
        <div className="top-actions">
          <button className="icon-btn" type="button" aria-label="Help" onClick={() => setShowHelp(true)}>
            <Icon name="help-circle" />
          </button>
          <div className="notification-wrap">
            <button
              className="icon-btn notification-btn"
              type="button"
              aria-label={`Notifications${unreadCount ? `, ${unreadCount} active` : ""}`}
              aria-expanded={showNotifications}
              onClick={() => setShowNotifications((shown) => !shown)}
            >
              <Icon name="bell" />
              {unreadCount > 0 && <span className="notification-count">{unreadCount > 99 ? "99+" : unreadCount}</span>}
            </button>
            {showNotifications && (
              <div className="notification-popover card" role="region" aria-label="Recent alerts">
                <div className="panel-header">
                  <div>
                    <div className="panel-title">Recent alerts</div>
                    <div className="panel-subtitle">{alerts.length} alerts from the API</div>
                  </div>
                  <button className="detail-close" type="button" aria-label="Close notifications" onClick={() => setShowNotifications(false)}>
                    <Icon name="x" size={14} />
                  </button>
                </div>
                {alerts.length === 0 ? (
                  <div className="notification-empty">No alerts available.</div>
                ) : alerts.slice(0, 5).map((alert, index) => {
                  const severity = eventSeverity(alert);
                  return (
                    <div className="notification-item" key={`${firstValue(alert, ["id", "alert_id"], "alert")}-${index}`}>
                      <strong>{firstValue(alert, ["alert_type", "type", "title"], "Security alert")}</strong>
                      <span className={`badge ${severityClass(severity)}`}>{severity}</span>
                      <p>{firstValue(alert, ["message", "description", "risk_reason"], "Alert raised by the security service.")}</p>
                      <small>{relativeTime(firstValue(alert, ["created_at", "createdAt", "timestamp"]))}</small>
                    </div>
                  );
                })}
              </div>
            )}
          </div>
          <div className="user">
            <div className="avatar">SD</div>
            <div>
              <div className="user-name">Administrator</div>
              <div className="user-role">Security Admin</div>
            </div>
          </div>
        </div>
      </header>
      {showHelp && <HelpDialog onClose={() => setShowHelp(false)} />}
    </>
  );
}
