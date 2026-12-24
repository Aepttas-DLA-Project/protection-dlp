import { recordAuditLog } from "../db.mjs";
import { HttpError, readJsonBody, requireAuth, requirePermission, sendJson } from "../http-utils.mjs";
import { analyticsExportSchema, endpointActionSchema, parseWithSchema, updateIncidentSchema } from "../validation.mjs";

function mapIncident(row) {
  return {
    id: row.id,
    title: row.title,
    policy: row.policy,
    user: row.user,
    channel: row.channel,
    severity: row.severity,
    status: row.status,
    raised: row.raised,
    assignee: row.assignee,
    dataType: row.data_type,
  };
}

function mapEndpoint(row) {
  return {
    id: row.id,
    host: row.host,
    user: row.user,
    os: row.os,
    agent: row.agent,
    status: row.status,
    compliance: row.compliance,
    lastSeen: row.last_seen,
    location: row.location,
  };
}

export async function handlePlatformRoutes({ method, pathname, req, res, db }) {
  if (method === "GET" && pathname === "/api/v1/incidents") {
    requireAuth(req, db);
    const rows = db.prepare("SELECT * FROM incidents ORDER BY created_at DESC, id DESC").all();
    sendJson(res, 200, rows.map(mapIncident));
    return true;
  }

  const incidentPatchMatch = pathname.match(/^\/api\/v1\/incidents\/([A-Za-z0-9_-]+)$/);
  if (incidentPatchMatch && method === "PATCH") {
    const session = requireAuth(req, db);
    requirePermission(session, "incident:manage");
    const id = incidentPatchMatch[1];

    const existing = db.prepare("SELECT * FROM incidents WHERE id = ?").get(id);
    if (!existing) throw new HttpError(404, "NOT_FOUND", `Incident ${id} not found.`);

    const rawBody = await readJsonBody(req);
    const parsed = parseWithSchema(updateIncidentSchema, rawBody);
    if (!parsed.ok) {
      throw new HttpError(400, parsed.error.code, parsed.error.message, parsed.error.details);
    }

    const nextStatus = parsed.data.status;
    const nextAssignee = parsed.data.assignee ?? (existing.assignee === "Unassigned" ? session.name : existing.assignee);

    db.prepare("UPDATE incidents SET status = ?, assignee = ? WHERE id = ?").run(nextStatus, nextAssignee, id);
    const updated = db.prepare("SELECT * FROM incidents WHERE id = ?").get(id);
    recordAuditLog(db, session.email, "incidents", "update_status", id, { status: nextStatus });
    sendJson(res, 200, mapIncident(updated));
    return true;
  }

  if (method === "GET" && pathname === "/api/v1/endpoints") {
    requireAuth(req, db);
    const rows = db.prepare("SELECT * FROM endpoints ORDER BY id DESC").all();
    sendJson(res, 200, rows.map(mapEndpoint));
    return true;
  }

  const endpointActionMatch = pathname.match(/^\/api\/v1\/endpoints\/([A-Za-z0-9_-]+)\/actions$/);
  if (endpointActionMatch && method === "POST") {
    const session = requireAuth(req, db);
    requirePermission(session, "endpoint:manage");
    const id = endpointActionMatch[1];

    const existing = db.prepare("SELECT * FROM endpoints WHERE id = ?").get(id);
    if (!existing) throw new HttpError(404, "NOT_FOUND", `Endpoint ${id} not found.`);

    const rawBody = await readJsonBody(req);
    const parsed = parseWithSchema(endpointActionSchema, rawBody);
    if (!parsed.ok) {
      throw new HttpError(400, parsed.error.code, parsed.error.message, parsed.error.details);
    }

    const action = parsed.data.action;
    let nextStatus = existing.status;
    let nextCompliance = existing.compliance;
    if (action === "Isolate") {
      nextStatus = "Offline";
    } else if (action === "Policy push" || action === "Restore") {
      nextStatus = "Protected";
      nextCompliance = Math.max(existing.compliance, 94);
    }

    db.prepare("UPDATE endpoints SET status = ?, compliance = ?, last_seen = 'Just now' WHERE id = ?").run(
      nextStatus,
      nextCompliance,
      id,
    );

    const updated = db.prepare("SELECT * FROM endpoints WHERE id = ?").get(id);
    recordAuditLog(db, session.email, "endpoints", action, id, { status: nextStatus });
    sendJson(res, 200, mapEndpoint(updated));
    return true;
  }

  if (method === "GET" && pathname === "/api/v1/compliance/controls") {
    requireAuth(req, db);
    const rows = db
      .prepare("SELECT framework, control, requirement, status, score, evidence, reviewed FROM compliance_controls ORDER BY id ASC")
      .all();
    sendJson(res, 200, rows);
    return true;
  }

  if (method === "POST" && pathname === "/api/v1/compliance/evidence") {
    const session = requireAuth(req, db);
    requirePermission(session, "compliance:review");
    const controls = db.prepare("SELECT framework, control, status, score FROM compliance_controls").all();
    recordAuditLog(db, session.email, "compliance", "generate_evidence_pack", "all", { count: controls.length });
    sendJson(res, 201, {
      packId: `EVD-${Date.now()}`,
      generatedAt: new Date().toISOString(),
      controlCount: controls.length,
    });
    return true;
  }

  if (method === "GET" && pathname === "/api/v1/monitoring/events") {
    requireAuth(req, db);
    const rows = db
      .prepare("SELECT id, time, actor, action, destination, classification, verdict, risk FROM monitor_events ORDER BY created_at DESC, id DESC LIMIT 30")
      .all();
    sendJson(res, 200, rows);
    return true;
  }

  if (method === "GET" && pathname === "/api/v1/analytics/reports") {
    requireAuth(req, db);
    sendJson(res, 200, {
      trend: [38, 52, 44, 61, 73, 58, 82, 69, 91, 77, 88, 96],
      channels: [
        ["Email", 38],
        ["Cloud upload", 27],
        ["Removable media", 18],
        ["Printing", 9],
        ["Messaging", 8],
      ],
      departments: [
        ["Finance", 92],
        ["Engineering", 74],
        ["People", 55],
        ["Sales", 48],
        ["Marketing", 31],
      ],
    });
    return true;
  }

  if (method === "POST" && pathname === "/api/v1/analytics/exports") {
    const session = requireAuth(req, db);
    requirePermission(session, "report:export");
    let body = {};
    try {
      body = await readJsonBody(req);
    } catch {
      body = {};
    }
    const parsed = parseWithSchema(analyticsExportSchema, body);
    const opts = parsed.ok ? parsed.data : { format: "CSV", range: "Last 30 days" };
    recordAuditLog(db, session.email, "analytics", "export_report", opts.format, opts);
    sendJson(res, 201, {
      exportId: `EXP-${Date.now()}`,
      format: opts.format,
      range: opts.range,
      generatedAt: new Date().toISOString(),
    });
    return true;
  }

  if (method === "POST" && pathname === "/api/v1/scans") {
    const session = requireAuth(req, db);
    const now = new Date().toISOString();
    db.prepare(
      `INSERT INTO classification_scans (source, records_analyzed, time_label, created_at) VALUES (?, ?, ?, ?)`,
    ).run("Enterprise Quick Scan", "2.8K records", "Just now", now);
    recordAuditLog(db, session.email, "platform", "quick_scan", "all", {});
    sendJson(res, 201, { queued: true, startedAt: now });
    return true;
  }

  if (method === "GET" && pathname === "/api/v1/audit-logs") {
    requireAuth(req, db);
    const logs = db
      .prepare("SELECT id, actor_email AS actor, module, action, target_id AS targetId, details_json AS detailsJson, created_at AS createdAt FROM audit_logs ORDER BY id DESC LIMIT 50")
      .all()
      .map((row) => ({
        ...row,
        details: JSON.parse(row.detailsJson),
      }));
    sendJson(res, 200, logs);
    return true;
  }

  return false;
}
