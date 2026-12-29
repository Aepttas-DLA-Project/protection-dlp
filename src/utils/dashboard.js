export function firstValue(object, keys, fallback = null) {
  if (!object || typeof object !== "object") return fallback;
  for (const key of keys) {
    if (object[key] !== undefined && object[key] !== null) return object[key];
  }
  return fallback;
}

export function numberValue(value, fallback = 0) {
  const number = Number(value);
  return Number.isFinite(number) ? number : fallback;
}

export function formatNumber(value) {
  return numberValue(value).toLocaleString("en-IN");
}

export function asArray(data) {
  if (Array.isArray(data)) return data;
  if (!data || typeof data !== "object") return [];
  const candidates = [
    data.items,
    data.data,
    data.results,
    data.records,
    data.incidents,
    data.alerts,
    data.events,
    data.scores,
  ];
  return candidates.find(Array.isArray) || [];
}

export function relativeTime(value) {
  if (!value) return "recent";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return String(value);

  const minutes = Math.floor(Math.max(0, Date.now() - date.getTime()) / 60000);
  const hours = Math.floor(minutes / 60);
  const days = Math.floor(hours / 24);
  if (minutes < 1) return "just now";
  if (minutes < 60) return `${minutes} min ago`;
  if (hours < 24) return `${hours} hr ago`;
  return `${days} day${days === 1 ? "" : "s"} ago`;
}

export function eventSeverity(item) {
  const raw = String(firstValue(item, [
    "severity", "risk_level", "riskLevel", "level", "priority",
  ], "LOW")).toUpperCase();
  if (raw.includes("CRITICAL")) return "CRITICAL";
  if (raw.includes("HIGH")) return "HIGH";
  if (raw.includes("MEDIUM")) return "MEDIUM";
  return "LOW";
}

export function severityClass(severity) {
  if (severity === "CRITICAL" || severity === "HIGH") return "badge-high";
  if (severity === "MEDIUM") return "badge-medium";
  return "badge-low";
}

export function eventIcon(item) {
  const text = `${firstValue(item, [
    "alert_type", "alertType", "event_type", "eventType", "type",
  ], "")} ${firstValue(item, ["message", "description", "detail"], "")}`.toLowerCase();
  if (text.includes("ai") || text.includes("llm") || text.includes("genai")) return "brain-circuit";
  if (text.includes("usb")) return "usb";
  if (text.includes("cloud")) return "cloud";
  if (text.includes("mail") || text.includes("email")) return "mail";
  if (text.includes("database") || text.includes("db")) return "database";
  return "shield-alert";
}

export function eventColor(item) {
  const icon = eventIcon(item);
  if (icon === "brain-circuit") return "red";
  if (icon === "usb") return "purple";
  if (icon === "cloud") return "blue";
  return "orange";
}

export function isActiveIncident(item) {
  const status = String(firstValue(item, ["status", "state"], "OPEN")).toUpperCase();
  return ["OPEN", "ACTIVE", "OPENED", "IN_PROGRESS", "PENDING"].includes(status);
}

export function riskScore(item) {
  return numberValue(firstValue(item, [
    "total_risk_score", "totalRiskScore", "risk_score", "riskScore", "score", "risk",
  ], null), NaN);
}

export function countDashboardRiskBands(records) {
  const counts = { "0-19": 0, "20-39": 0, "40-59": 0, "60-79": 0, "80-100": 0 };
  records.forEach((item) => {
    const score = riskScore(item);
    if (score >= 0 && score < 20) counts["0-19"] += 1;
    else if (score < 40 && score >= 20) counts["20-39"] += 1;
    else if (score < 60 && score >= 40) counts["40-59"] += 1;
    else if (score < 80 && score >= 60) counts["60-79"] += 1;
    else if (score <= 100 && score >= 80) counts["80-100"] += 1;
  });
  return counts;
}

export function countScoresByBand(records, bands) {
  const counts = Object.fromEntries(bands.map((band) => [band.range, 0]));
  records.forEach((item) => {
    const score = riskScore(item);
    if (!Number.isFinite(score)) return;

    const matchingBand = bands.reduce((best, band) => {
      const minimum = numberValue(band.min);
      if (score < minimum) return best;
      if (!best || minimum > numberValue(best.min)) return band;
      return best;
    }, null);
    if (matchingBand) counts[matchingBand.range] += 1;
  });
  return counts;
}

export function formatHour(hour) {
  const value = Number(hour);
  if (!Number.isFinite(value) || value < 0 || value > 23) return "Not recorded";
  return `${String(value).padStart(2, "0")}:00`;
}

export function parseRiskReasons(raw) {
  if (!raw) return "";
  if (Array.isArray(raw)) return raw.join(" · ");

  try {
    const parsed = JSON.parse(raw);
    if (Array.isArray(parsed)) return parsed.join(" · ");
  } catch {
    return String(raw);
  }

  return String(raw);
}

export function filterRecords(records, query, range) {
  const normalizedQuery = query.trim().toLowerCase();
  const days = range === "24h" ? 1 : range === "7d" ? 7 : range === "30d" ? 30 : null;
  const minimumDate = days === null ? null : Date.now() - days * 24 * 60 * 60 * 1000;

  return records.filter((record) => {
    if (normalizedQuery && !JSON.stringify(record).toLowerCase().includes(normalizedQuery)) {
      return false;
    }

    if (minimumDate === null) return true;
    const timestamp = firstValue(record, [
      "created_at", "createdAt", "timestamp", "event_time", "eventTime",
      "time", "detected_at", "updated_at", "updatedAt",
    ]);
    if (!timestamp) return true;
    const date = new Date(timestamp);
    return Number.isNaN(date.getTime()) || date.getTime() >= minimumDate;
  });
}
