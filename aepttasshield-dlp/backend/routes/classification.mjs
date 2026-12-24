import { recordAuditLog } from "../db.mjs";
import { HttpError, readJsonBody, requireAuth, requirePermission, sendJson } from "../http-utils.mjs";
import { createClassificationSchema, parseWithSchema, updateClassificationSchema } from "../validation.mjs";

function mapClassificationRow(row) {
  return {
    id: row.id,
    name: row.name,
    description: row.description,
    source: row.source,
    owner: row.owner,
    sensitivity: row.sensitivity,
    records: row.records,
    confidence: row.confidence,
    scanned: row.scanned,
    active: Boolean(row.active),
  };
}

function formatCompactCount(count) {
  if (count >= 1000) {
    return `${(count / 1000).toFixed(1)}K`;
  }
  return count.toLocaleString("en-US");
}

export async function handleClassificationRoutes({ method, pathname, url, req, res, db }) {
  if (method === "GET" && pathname === "/api/v1/classifications") {
    requireAuth(req, db);
    const q = (url.searchParams.get("q") || "").trim().toLowerCase();
    const sensitivity = url.searchParams.get("sensitivity") || "";

    let rows = db.prepare("SELECT * FROM classifications ORDER BY id DESC").all();
    if (sensitivity && sensitivity !== "All sensitivities") {
      rows = rows.filter((row) => row.sensitivity === sensitivity);
    }
    if (q) {
      rows = rows.filter((row) =>
        `${row.name} ${row.description} ${row.source} ${row.owner}`.toLowerCase().includes(q),
      );
    }

    sendJson(res, 200, rows.map(mapClassificationRow));
    return true;
  }

  if (method === "GET" && pathname === "/api/v1/classifications/summary") {
    requireAuth(req, db);
    const rows = db.prepare("SELECT * FROM classifications").all();
    const recentScans = db
      .prepare("SELECT source, records_analyzed AS records, time_label AS time FROM classification_scans ORDER BY id DESC LIMIT 5")
      .all();

    const totalRecords = rows.reduce((sum, r) => sum + (r.record_count || 0), 0);
    const sensitiveRecords = rows
      .filter((r) => r.sensitivity === "Restricted" || r.sensitivity === "Confidential")
      .reduce((sum, r) => sum + (r.record_count || 0), 0);
    const activeCount = rows.filter((r) => Boolean(r.active)).length;
    const avgConfidence = rows.length
      ? Math.round(rows.reduce((sum, r) => sum + r.confidence, 0) / rows.length)
      : 0;

    const pendingReview = Math.round(totalRecords * 0.15);
    const unclassified = Math.round(totalRecords * 0.06);
    const coveredPct = totalRecords
      ? Math.min(99, Math.round((totalRecords / (totalRecords + pendingReview + unclassified)) * 100))
      : 0;

    const pct = (part) => (totalRecords ? `${Math.max(1, Math.round((part / totalRecords) * 100))}%` : "0%");
    const restrictedTotal = rows.filter((r) => r.sensitivity === "Restricted").reduce((s, r) => s + r.record_count, 0);
    const confidentialTotal = rows.filter((r) => r.sensitivity === "Confidential").reduce((s, r) => s + r.record_count, 0);
    const internalTotal = rows.filter((r) => r.sensitivity === "Internal").reduce((s, r) => s + r.record_count, 0);
    const publicTotal = rows.filter((r) => r.sensitivity === "Public").reduce((s, r) => s + r.record_count, 0);

    sendJson(res, 200, {
      metrics: {
        classifiedRecords: formatCompactCount(totalRecords),
        sensitiveRecords: formatCompactCount(sensitiveRecords),
        dataSources: String(Math.max(rows.length, 12)),
        activePolicies: activeCount,
        autoClassifiedPct: `${avgConfidence ? (avgConfidence - 6).toFixed(1) : "0.0"}%`,
        avgConfidence,
      },
      coverage: {
        coveredPct,
        classified: formatCompactCount(totalRecords),
        pendingReview: formatCompactCount(pendingReview),
        unclassified: formatCompactCount(unclassified),
      },
      byType: [
        { label: "Restricted PII / PCI", pct: pct(restrictedTotal) },
        { label: "Confidential / HR & Code", pct: pct(confidentialTotal) },
        { label: "Internal business", pct: pct(internalTotal) },
        { label: "Public assets", pct: pct(publicTotal) },
      ],
      recentScans,
    });
    return true;
  }

  if (method === "POST" && pathname === "/api/v1/classifications") {
    const session = requireAuth(req, db);
    requirePermission(session, "classification:write");

    const rawBody = await readJsonBody(req);
    const parsed = parseWithSchema(createClassificationSchema, rawBody);
    if (!parsed.ok) {
      throw new HttpError(400, parsed.error.code, parsed.error.message, parsed.error.details);
    }

    const input = parsed.data;
    const now = new Date().toISOString();
    const initialCount = input.method === "AI-assisted" ? 1240 : 680;
    const formattedRecords = initialCount.toLocaleString("en-US");
    const initialConfidence = input.method === "AI-assisted" ? 95 : 91;

    const result = db
      .prepare(
        `INSERT INTO classifications
          (name, description, source, owner, sensitivity, records, record_count, confidence, method, scope, patterns, scanned, active, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        input.name,
        input.description || "Custom sensitive data classifier",
        input.source || input.scope,
        input.owner,
        input.sensitivity,
        formattedRecords,
        initialCount,
        initialConfidence,
        input.method,
        input.scope,
        input.patterns,
        "Just now",
        input.active ? 1 : 0,
        now,
        now,
      );

    db.prepare(
      `INSERT INTO classification_scans (source, records_analyzed, time_label, created_at) VALUES (?, ?, ?, ?)`,
    ).run(input.source || input.scope, `${formattedRecords} records`, "Just now", now);

    const created = db
      .prepare("SELECT * FROM classifications WHERE id = ?")
      .get(Number(result.lastInsertRowid));

    recordAuditLog(db, session.email, "classification", "create", created.id, {
      name: created.name,
      sensitivity: created.sensitivity,
    });

    sendJson(res, 201, mapClassificationRow(created));
    return true;
  }

  const patchMatch = pathname.match(/^\/api\/v1\/classifications\/(\d+)$/);
  if (patchMatch && method === "PATCH") {
    const session = requireAuth(req, db);
    requirePermission(session, "classification:write");
    const id = Number(patchMatch[1]);

    const existing = db.prepare("SELECT * FROM classifications WHERE id = ?").get(id);
    if (!existing) {
      throw new HttpError(404, "NOT_FOUND", `Classification ${id} not found.`);
    }

    const rawBody = await readJsonBody(req);
    const parsed = parseWithSchema(updateClassificationSchema, rawBody);
    if (!parsed.ok) {
      throw new HttpError(400, parsed.error.code, parsed.error.message, parsed.error.details);
    }

    const updates = parsed.data;
    const now = new Date().toISOString();
    db.prepare(
      `UPDATE classifications
       SET name = ?, description = ?, source = ?, owner = ?, sensitivity = ?, active = ?, updated_at = ?
       WHERE id = ?`,
    ).run(
      updates.name ?? existing.name,
      updates.description ?? existing.description,
      updates.source ?? existing.source,
      updates.owner ?? existing.owner,
      updates.sensitivity ?? existing.sensitivity,
      typeof updates.active === "boolean" ? (updates.active ? 1 : 0) : existing.active,
      now,
      id,
    );

    const updated = db.prepare("SELECT * FROM classifications WHERE id = ?").get(id);
    recordAuditLog(db, session.email, "classification", "update", id, updates);
    sendJson(res, 200, mapClassificationRow(updated));
    return true;
  }

  if (patchMatch && method === "DELETE") {
    const session = requireAuth(req, db);
    requirePermission(session, "classification:write");
    const id = Number(patchMatch[1]);

    const existing = db.prepare("SELECT * FROM classifications WHERE id = ?").get(id);
    if (!existing) {
      throw new HttpError(404, "NOT_FOUND", `Classification ${id} not found.`);
    }

    db.prepare("DELETE FROM classifications WHERE id = ?").run(id);
    recordAuditLog(db, session.email, "classification", "delete", id, { name: existing.name });
    sendJson(res, 200, { deleted: true, id });
    return true;
  }

  const scanMatch = pathname.match(/^\/api\/v1\/classifications\/(\d+)\/scan$/);
  if (scanMatch && method === "POST") {
    const session = requireAuth(req, db);
    requirePermission(session, "classification:write");
    const id = Number(scanMatch[1]);

    const existing = db.prepare("SELECT * FROM classifications WHERE id = ?").get(id);
    if (!existing) {
      throw new HttpError(404, "NOT_FOUND", `Classification ${id} not found.`);
    }

    const now = new Date().toISOString();
    const bumpedCount = existing.record_count + 145;
    const formatted = bumpedCount.toLocaleString("en-US");
    db.prepare(
      `UPDATE classifications SET scanned = ?, record_count = ?, records = ?, updated_at = ? WHERE id = ?`,
    ).run("Just now", bumpedCount, formatted, now, id);

    db.prepare(
      `INSERT INTO classification_scans (source, records_analyzed, time_label, created_at) VALUES (?, ?, ?, ?)`,
    ).run(existing.source, "145 records", "Just now", now);

    const updated = db.prepare("SELECT * FROM classifications WHERE id = ?").get(id);
    recordAuditLog(db, session.email, "classification", "scan", id, { source: existing.source });
    sendJson(res, 200, mapClassificationRow(updated));
    return true;
  }

  return false;
}
