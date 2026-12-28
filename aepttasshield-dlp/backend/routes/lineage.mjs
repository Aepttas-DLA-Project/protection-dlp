import { recordAuditLog } from "../db.mjs";
import { HttpError, readJsonBody, requireAuth, requirePermission, sendJson } from "../http-utils.mjs";
import { lineageFlowActionSchema, parseWithSchema, provenanceResolutionSchema } from "../validation.mjs";

function mapProvenanceRow(row) {
  return {
    id: row.id,
    time: row.time,
    source: row.source,
    system: row.system,
    process: row.process,
    target: row.target,
    transform: row.transform,
    risk: row.risk,
    trust: row.trust,
    sensitivity: row.sensitivity,
    verified: Boolean(row.verified),
    knownEtl: Boolean(row.known_etl),
    resolution: row.resolution || "",
  };
}

function getHydratedFlows(db) {
  const flows = db.prepare("SELECT id, name, sensitivity, owner FROM lineage_flows ORDER BY id ASC").all();
  const eventsStmt = db.prepare(
    "SELECT id, name, channel, time, actor, device, destination, action, risk, policy, note FROM lineage_events WHERE flow_id = ? ORDER BY seq ASC",
  );
  return flows.map((flow) => ({
    id: flow.id,
    name: flow.name,
    sensitivity: flow.sensitivity,
    owner: flow.owner,
    events: eventsStmt.all(flow.id),
  }));
}

function createIncidentFromLineage(db, { title, policy, user, channel, severity, dataType }) {
  const num = Math.floor(4900 + (Date.now() % 900));
  const id = `INC-${num}`;
  const now = new Date().toISOString();
  db.prepare(
    `INSERT OR REPLACE INTO incidents (id, title, policy, user, channel, severity, status, raised, assignee, data_type, created_at)
     VALUES (?, ?, ?, ?, ?, ?, 'Open', 'Just now', 'Unassigned', ?, ?)`,
  ).run(id, title, policy, user, channel, severity, dataType, now);
  return id;
}

export async function handleLineageRoutes({ method, pathname, url, req, res, db }) {
  if (method === "GET" && pathname === "/api/v1/lineage/workspace") {
    requireAuth(req, db);
    const flows = getHydratedFlows(db);
    const provenance = db.prepare("SELECT * FROM lineage_provenance ORDER BY id ASC").all().map(mapProvenanceRow);
    sendJson(res, 200, { flows, provenance });
    return true;
  }

  if (method === "GET" && pathname === "/api/v1/lineage/flows") {
    requireAuth(req, db);
    const search = (url.searchParams.get("search") || "").trim().toLowerCase();
    let flows = getHydratedFlows(db);
    if (search) {
      flows = flows.filter((x) =>
        `${x.name} ${x.id} ${x.owner} ${x.sensitivity} ${x.events.map((e) => `${e.actor} ${e.device} ${e.destination} ${e.policy}`).join(" ")}`
          .toLowerCase()
          .includes(search),
      );
    }
    sendJson(res, 200, flows);
    return true;
  }

  if (method === "GET" && pathname === "/api/v1/lineage/provenance") {
    requireAuth(req, db);
    const rows = db.prepare("SELECT * FROM lineage_provenance ORDER BY id ASC").all().map(mapProvenanceRow);
    sendJson(res, 200, rows);
    return true;
  }

  const provMatch = pathname.match(/^\/api\/v1\/lineage\/provenance\/([A-Za-z0-9_-]+)$/);
  if (provMatch && method === "PATCH") {
    const session = requireAuth(req, db);
    requirePermission(session, "lineage:write");
    const id = provMatch[1];

    const existing = db.prepare("SELECT * FROM lineage_provenance WHERE id = ?").get(id);
    if (!existing) throw new HttpError(404, "NOT_FOUND", `Provenance flow ${id} not found.`);

    const rawBody = await readJsonBody(req);
    const parsed = parseWithSchema(provenanceResolutionSchema, rawBody);
    if (!parsed.ok) {
      throw new HttpError(400, parsed.error.code, parsed.error.message, parsed.error.details);
    }

    const act = parsed.data.action;
    let verified = existing.verified;
    let knownEtl = existing.known_etl;
    let resolution = existing.resolution;
    let incidentId = null;

    if (act === "whitelist") {
      verified = 1;
      knownEtl = 1;
      resolution = "Whitelisted";
    } else if (act === "suppress") {
      resolution = "Suppressed";
    } else if (act === "authorize") {
      verified = 1;
      resolution = "Authorized";
    } else if (act === "raise_incident") {
      resolution = "Incident raised";
      incidentId = createIncidentFromLineage(db, {
        title: `Unverified lineage egress from ${existing.source} to ${existing.target}`,
        policy: "Lineage Anomaly Guard",
        user: existing.process,
        channel: existing.system,
        severity: existing.risk === "High" ? "Critical" : existing.risk === "Med" ? "High" : "Medium",
        dataType: `${existing.sensitivity} Data`,
      });
    }

    db.prepare(
      `UPDATE lineage_provenance SET verified = ?, known_etl = ?, resolution = ? WHERE id = ?`,
    ).run(verified, knownEtl, resolution, id);

    const updated = db.prepare("SELECT * FROM lineage_provenance WHERE id = ?").get(id);
    recordAuditLog(db, session.email, "lineage", `provenance_${act}`, id, {
      resolution,
      ...(incidentId ? { incidentId } : {}),
    });
    sendJson(res, 200, {
      item: mapProvenanceRow(updated),
      ...(incidentId ? { incidentId } : {}),
    });
    return true;
  }

  const flowActionMatch = pathname.match(/^\/api\/v1\/lineage\/flows\/([A-Za-z0-9_-]+)\/actions$/);
  if (flowActionMatch && method === "POST") {
    const session = requireAuth(req, db);
    requirePermission(session, "lineage:write");
    const flowId = flowActionMatch[1];

    const flow = db.prepare("SELECT * FROM lineage_flows WHERE id = ?").get(flowId);
    if (!flow) throw new HttpError(404, "NOT_FOUND", `Lineage flow ${flowId} not found.`);

    const rawBody = await readJsonBody(req);
    const parsed = parseWithSchema(lineageFlowActionSchema, rawBody);
    if (!parsed.ok) {
      throw new HttpError(400, parsed.error.code, parsed.error.message, parsed.error.details);
    }

    const { action, reason } = parsed.data;
    let incidentId = null;
    if (action === "Open incident") {
      const blockedEvent = db
        .prepare("SELECT * FROM lineage_events WHERE flow_id = ? AND action = 'Blocked' ORDER BY seq DESC LIMIT 1")
        .get(flowId);
      incidentId = createIncidentFromLineage(db, {
        title: `Lineage violation on ${flow.name} (${flowId})`,
        policy: blockedEvent ? blockedEvent.policy : "Lineage Egress Control",
        user: blockedEvent ? blockedEvent.actor : flow.owner,
        channel: blockedEvent ? blockedEvent.channel : "Cloud",
        severity: flow.sensitivity === "Restricted" ? "Critical" : "High",
        dataType: flow.name,
      });
    }

    recordAuditLog(db, session.email, "lineage", "flow_action", flowId, {
      action,
      reason,
      ...(incidentId ? { incidentId } : {}),
    });

    sendJson(res, 200, {
      ok: true,
      flowId,
      action,
      reason,
      ...(incidentId ? { incidentId } : {}),
      message: incidentId
        ? `${action} executed and created ${incidentId}.`
        : `${action} recorded and enforced for flow ${flowId}.`,
    });
    return true;
  }

  return false;
}
