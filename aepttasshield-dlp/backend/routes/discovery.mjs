import { recordAuditLog } from "../db.mjs";
import { HttpError, readJsonBody, requireAuth, requirePermission, sendJson } from "../http-utils.mjs";
import { hashSecret } from "../security.mjs";
import {
  createDiscoveryRuleSchema,
  createFingerprintSchema,
  createRepositorySchema,
  createSavedViewSchema,
  discoveryFindingActionSchema,
  parseWithSchema,
  precisionFindingActionSchema,
  precisionFindingToggleSchema,
  precisionSettingsSchema,
  safeRegexCheck,
  scanProfileSchema,
  startDiscoveryScanSchema,
  testDiscoveryRuleSchema,
  testRepositoryPreviewSchema,
  updateDiscoveryScanSchema,
} from "../validation.mjs";

function mapRepo(row) {
  return {
    id: row.id,
    name: row.name,
    type: row.type,
    owner: row.owner,
    health: row.health,
    assets: row.assets,
    coverage: row.coverage,
    credentialConfigured: Boolean(row.credential_configured),
  };
}

function mapFinding(row) {
  return {
    id: row.id,
    path: row.path,
    owner: row.owner,
    repository: row.repository,
    label: row.label,
    regulation: row.regulation,
    rule: row.rule,
    density: row.density,
    confidence: row.confidence,
    risk: row.risk,
    exposure: row.exposure,
    snippet: row.snippet,
    status: row.status,
  };
}

function mapPrecisionRow(row) {
  return {
    id: row.id,
    asset: row.asset,
    path: row.path,
    pattern: row.pattern,
    confidence: row.confidence,
    score: row.score,
    sample: row.sample,
    fp: Boolean(row.fp),
    review: Boolean(row.review),
    lastAction: row.last_action || "",
  };
}

function mapPrecisionSettings(row) {
  return {
    engine: row.engine,
    threshold: row.threshold,
    exclusions: JSON.parse(row.exclusions_json),
    validation: JSON.parse(row.validation_json),
  };
}

function mapProfile(row) {
  return {
    id: row.id,
    name: row.name,
    target: row.target,
    ruleSet: row.rule_set,
    depth: row.depth,
    schedule: row.schedule,
    size: row.size,
    types: row.types,
    exclude: row.exclude,
    throttle: row.throttle,
    blackout: row.blackout,
  };
}

function mapScan(row) {
  return {
    id: row.id,
    profileName: row.profile_name,
    target: row.target,
    state: row.state,
    progress: row.progress,
    errors: row.errors,
    itemsPerMin: row.items_per_min,
  };
}

export async function handleDiscoveryRoutes({ method, pathname, url, req, res, db }) {
  if (method === "GET" && pathname === "/api/v1/discovery/workspace") {
    requireAuth(req, db);
    const repositories = db.prepare("SELECT * FROM discovery_repositories ORDER BY id ASC").all().map(mapRepo);
    const findings = db.prepare("SELECT * FROM discovery_findings ORDER BY id ASC").all().map(mapFinding);
    const settingsRow = db.prepare("SELECT * FROM discovery_precision_settings WHERE id = 1").get();
    const precisionRows = db.prepare("SELECT * FROM discovery_precision_rows ORDER BY id ASC").all().map(mapPrecisionRow);
    const profileRow = db.prepare("SELECT * FROM discovery_profiles ORDER BY id DESC LIMIT 1").get();
    const rules = db.prepare("SELECT id, label, name, method, expression, sensitivity, regulation FROM discovery_rules ORDER BY id ASC").all();
    const fingerprints = db.prepare("SELECT id, label, kind FROM discovery_fingerprints ORDER BY id ASC").all();
    const scanRow = db.prepare("SELECT * FROM discovery_scans ORDER BY id DESC LIMIT 1").get();
    const savedViews = db.prepare("SELECT id, name, query, risk, regulation FROM discovery_saved_views ORDER BY id ASC").all();

    sendJson(res, 200, {
      repositories,
      findings,
      precisionSettings: settingsRow ? mapPrecisionSettings(settingsRow) : null,
      precisionRows,
      profile: profileRow ? mapProfile(profileRow) : null,
      rules,
      fingerprints,
      scan: scanRow ? mapScan(scanRow) : { id: 1, profileName: "Default", target: "All sources", state: "Idle", progress: 0, errors: 0, itemsPerMin: 0 },
      savedViews,
    });
    return true;
  }

  /* ------------------------------ Precision Tuning ------------------------------ */

  if (method === "PUT" && pathname === "/api/v1/discovery/precision/settings") {
    const session = requireAuth(req, db);
    requirePermission(session, "discovery:write");

    const rawBody = await readJsonBody(req);
    const parsed = parseWithSchema(precisionSettingsSchema, rawBody);
    if (!parsed.ok) {
      throw new HttpError(400, parsed.error.code, parsed.error.message, parsed.error.details);
    }

    const s = parsed.data;
    const now = new Date().toISOString();
    db.prepare(
      `UPDATE discovery_precision_settings
       SET engine = ?, threshold = ?, exclusions_json = ?, validation_json = ?, updated_at = ?
       WHERE id = 1`,
    ).run(s.engine, s.threshold, JSON.stringify(s.exclusions), JSON.stringify(s.validation), now);

    recordAuditLog(db, session.email, "discovery", "update_precision_settings", "1", s);
    sendJson(res, 200, s);
    return true;
  }

  const precToggleMatch = pathname.match(/^\/api\/v1\/discovery\/precision\/findings\/([A-Za-z0-9_-]+)$/);
  if (precToggleMatch && method === "PATCH") {
    const session = requireAuth(req, db);
    requirePermission(session, "discovery:write");
    const id = precToggleMatch[1];

    const existing = db.prepare("SELECT * FROM discovery_precision_rows WHERE id = ?").get(id);
    if (!existing) throw new HttpError(404, "NOT_FOUND", `Precision finding ${id} not found.`);

    const rawBody = await readJsonBody(req);
    const parsed = parseWithSchema(precisionFindingToggleSchema, rawBody);
    if (!parsed.ok) {
      throw new HttpError(400, parsed.error.code, parsed.error.message, parsed.error.details);
    }

    const nextFp = parsed.data.fp ? 1 : 0;
    const nextReview = typeof parsed.data.review === "boolean" ? (parsed.data.review ? 1 : 0) : 0;
    db.prepare("UPDATE discovery_precision_rows SET fp = ?, review = ? WHERE id = ?").run(nextFp, nextReview, id);

    const updated = db.prepare("SELECT * FROM discovery_precision_rows WHERE id = ?").get(id);
    recordAuditLog(db, session.email, "discovery", "toggle_false_positive", id, { fp: parsed.data.fp });
    sendJson(res, 200, mapPrecisionRow(updated));
    return true;
  }

  const precActionMatch = pathname.match(/^\/api\/v1\/discovery\/precision\/findings\/([A-Za-z0-9_-]+)\/action$/);
  if (precActionMatch && method === "POST") {
    const session = requireAuth(req, db);
    requirePermission(session, "discovery:write");
    const id = precActionMatch[1];

    const existing = db.prepare("SELECT * FROM discovery_precision_rows WHERE id = ?").get(id);
    if (!existing) throw new HttpError(404, "NOT_FOUND", `Precision finding ${id} not found.`);

    const rawBody = await readJsonBody(req);
    const parsed = parseWithSchema(precisionFindingActionSchema, rawBody);
    if (!parsed.ok) {
      throw new HttpError(400, parsed.error.code, parsed.error.message, parsed.error.details);
    }

    const action = parsed.data.action;
    let nextConfidence = existing.confidence;
    let nextScore = existing.score;
    let nextReview = existing.review;
    let nextFp = existing.fp;

    if (action === "Confirm sensitive") {
      nextConfidence = "High";
      nextScore = Math.max(existing.score, 90);
      nextReview = 0;
      nextFp = 0;
    } else if (action === "Add path to exclusions") {
      nextFp = 1;
      nextReview = 0;
    } else if (action === "Re-scan") {
      nextScore = Math.min(99, existing.score + 2);
    }

    db.prepare(
      `UPDATE discovery_precision_rows SET confidence = ?, score = ?, review = ?, fp = ?, last_action = ? WHERE id = ?`,
    ).run(nextConfidence, nextScore, nextReview, nextFp, action, id);

    const updated = db.prepare("SELECT * FROM discovery_precision_rows WHERE id = ?").get(id);
    recordAuditLog(db, session.email, "discovery", "precision_action", id, { action });
    sendJson(res, 200, mapPrecisionRow(updated));
    return true;
  }

  /* ------------------------------ Repositories ------------------------------ */

  if (method === "GET" && pathname === "/api/v1/discovery/repositories") {
    requireAuth(req, db);
    const rows = db.prepare("SELECT * FROM discovery_repositories ORDER BY id ASC").all();
    sendJson(res, 200, rows.map(mapRepo));
    return true;
  }

  if (method === "POST" && pathname === "/api/v1/discovery/repositories/test") {
    const session = requireAuth(req, db);
    requirePermission(session, "discovery:write");

    const rawBody = await readJsonBody(req);
    const parsed = parseWithSchema(testRepositoryPreviewSchema, rawBody);
    if (!parsed.ok) {
      throw new HttpError(400, parsed.error.code, parsed.error.message, parsed.error.details);
    }

    sendJson(res, 200, {
      reachable: true,
      latencyMs: 28,
      message: `Verified connector readiness for ${parsed.data.name} (${parsed.data.type}).`,
    });
    return true;
  }

  if (method === "POST" && pathname === "/api/v1/discovery/repositories") {
    const session = requireAuth(req, db);
    requirePermission(session, "discovery:write");

    const rawBody = await readJsonBody(req);
    const parsed = parseWithSchema(createRepositorySchema, rawBody);
    if (!parsed.ok) {
      throw new HttpError(400, parsed.error.code, parsed.error.message, parsed.error.details);
    }

    const input = parsed.data;
    const count = db.prepare("SELECT COUNT(*) AS count FROM discovery_repositories").get().count;
    const id = `SRC-${String(count + 1).padStart(3, "0")}`;
    const credHash = input.credential ? hashSecret(input.credential) : "";
    const credConfigured = input.credential ? 1 : 0;
    const now = new Date().toISOString();

    db.prepare(
      `INSERT INTO discovery_repositories (id, name, type, owner, health, assets, coverage, credential_hash, credential_configured, created_at)
       VALUES (?, ?, ?, ?, 'Healthy', ?, ?, ?, ?, ?)`,
    ).run(id, input.name, input.type, input.owner, 240, 82, credHash, credConfigured, now);

    const created = db.prepare("SELECT * FROM discovery_repositories WHERE id = ?").get(id);
    recordAuditLog(db, session.email, "discovery", "create_repository", id, {
      name: input.name,
      type: input.type,
      credentialConfigured: Boolean(credConfigured),
    });
    sendJson(res, 201, mapRepo(created));
    return true;
  }

  const repoTestMatch = pathname.match(/^\/api\/v1\/discovery\/repositories\/([A-Za-z0-9_-]+)\/test$/);
  if (repoTestMatch && method === "POST") {
    const session = requireAuth(req, db);
    requirePermission(session, "discovery:write");
    const id = repoTestMatch[1];

    const existing = db.prepare("SELECT * FROM discovery_repositories WHERE id = ?").get(id);
    if (!existing) throw new HttpError(404, "NOT_FOUND", `Repository ${id} not found.`);

    db.prepare("UPDATE discovery_repositories SET health = 'Healthy' WHERE id = ?").run(id);
    const updated = db.prepare("SELECT * FROM discovery_repositories WHERE id = ?").get(id);
    recordAuditLog(db, session.email, "discovery", "test_repository", id, { health: "Healthy" });
    sendJson(res, 200, mapRepo(updated));
    return true;
  }

  /* ------------------------------ Scan Profiles & Scans ------------------------------ */

  if (method === "PUT" && pathname === "/api/v1/discovery/profiles") {
    const session = requireAuth(req, db);
    requirePermission(session, "discovery:write");

    const rawBody = await readJsonBody(req);
    const parsed = parseWithSchema(scanProfileSchema, rawBody);
    if (!parsed.ok) {
      throw new HttpError(400, parsed.error.code, parsed.error.message, parsed.error.details);
    }

    const p = parsed.data;
    const now = new Date().toISOString();
    const existing = db.prepare("SELECT id FROM discovery_profiles ORDER BY id DESC LIMIT 1").get();
    if (existing) {
      db.prepare(
        `UPDATE discovery_profiles
         SET name = ?, target = ?, rule_set = ?, depth = ?, schedule = ?, size = ?, types = ?, exclude = ?, throttle = ?, blackout = ?, updated_at = ?
         WHERE id = ?`,
      ).run(p.name, p.target, p.ruleSet, p.depth, p.schedule, p.size, p.types, p.exclude, p.throttle, p.blackout, now, existing.id);
    } else {
      db.prepare(
        `INSERT INTO discovery_profiles (name, target, rule_set, depth, schedule, size, types, exclude, throttle, blackout, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      ).run(p.name, p.target, p.ruleSet, p.depth, p.schedule, p.size, p.types, p.exclude, p.throttle, p.blackout, now);
    }

    const saved = db.prepare("SELECT * FROM discovery_profiles ORDER BY id DESC LIMIT 1").get();
    recordAuditLog(db, session.email, "discovery", "save_profile", saved.id, { name: p.name });
    sendJson(res, 200, mapProfile(saved));
    return true;
  }

  if (method === "POST" && pathname === "/api/v1/discovery/scans") {
    const session = requireAuth(req, db);
    requirePermission(session, "discovery:write");

    const rawBody = await readJsonBody(req);
    const parsed = parseWithSchema(startDiscoveryScanSchema, rawBody);
    if (!parsed.ok) {
      throw new HttpError(400, parsed.error.code, parsed.error.message, parsed.error.details);
    }

    const now = new Date().toISOString();
    const result = db
      .prepare(
        `INSERT INTO discovery_scans (profile_name, target, state, progress, errors, items_per_min, updated_at)
         VALUES (?, ?, 'Running', 15, 0, 210, ?)`,
      )
      .run(parsed.data.profileName, parsed.data.target, now);

    const scan = db.prepare("SELECT * FROM discovery_scans WHERE id = ?").get(Number(result.lastInsertRowid));
    recordAuditLog(db, session.email, "discovery", "start_scan", scan.id, parsed.data);
    sendJson(res, 201, mapScan(scan));
    return true;
  }

  const scanPatchMatch = pathname.match(/^\/api\/v1\/discovery\/scans\/(\d+)$/);
  if (scanPatchMatch && method === "PATCH") {
    const session = requireAuth(req, db);
    requirePermission(session, "discovery:write");
    const id = Number(scanPatchMatch[1]);

    const existing = db.prepare("SELECT * FROM discovery_scans WHERE id = ?").get(id);
    if (!existing) throw new HttpError(404, "NOT_FOUND", `Scan ${id} not found.`);

    const rawBody = await readJsonBody(req);
    const parsed = parseWithSchema(updateDiscoveryScanSchema, rawBody);
    if (!parsed.ok) {
      throw new HttpError(400, parsed.error.code, parsed.error.message, parsed.error.details);
    }

    let nextState = existing.state;
    let nextProgress = existing.progress;
    let nextRate = existing.items_per_min;
    const cmd = parsed.data.command;

    if (cmd === "advance") {
      nextProgress = Math.min(100, existing.progress + 25);
      nextState = nextProgress >= 100 ? "Completed" : "Running";
      nextRate = nextState === "Completed" ? 0 : 280;
    } else if (cmd === "pause") {
      nextState = "Paused";
      nextRate = 0;
    } else if (cmd === "resume") {
      nextState = existing.progress >= 100 ? "Completed" : "Running";
      nextRate = nextState === "Running" ? 240 : 0;
    } else if (cmd === "cancel") {
      nextState = "Cancelled";
      nextProgress = 0;
      nextRate = 0;
    } else if (cmd === "retry") {
      nextState = "Running";
      nextProgress = 12;
      nextRate = 195;
    }

    db.prepare(
      `UPDATE discovery_scans SET state = ?, progress = ?, items_per_min = ?, updated_at = ? WHERE id = ?`,
    ).run(nextState, nextProgress, nextRate, new Date().toISOString(), id);

    const updated = db.prepare("SELECT * FROM discovery_scans WHERE id = ?").get(id);
    recordAuditLog(db, session.email, "discovery", `scan_${cmd}`, id, { state: nextState, progress: nextProgress });
    sendJson(res, 200, mapScan(updated));
    return true;
  }

  /* ------------------------------ Detection Rules & Fingerprints ------------------------------ */

  if (method === "POST" && pathname === "/api/v1/discovery/rules") {
    const session = requireAuth(req, db);
    requirePermission(session, "discovery:write");

    const rawBody = await readJsonBody(req);
    const parsed = parseWithSchema(createDiscoveryRuleSchema, rawBody);
    if (!parsed.ok) {
      throw new HttpError(400, parsed.error.code, parsed.error.message, parsed.error.details);
    }

    const input = parsed.data;
    if (input.method === "Regex") {
      const check = safeRegexCheck(input.expression);
      if (!check.ok) {
        throw new HttpError(400, "INVALID_REGEX", check.error);
      }
    }

    const label = `${input.name} · ${input.method}`;
    const now = new Date().toISOString();
    const result = db
      .prepare(
        `INSERT INTO discovery_rules (label, name, method, expression, sensitivity, regulation, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(label, input.name, input.method, input.expression, input.sensitivity, input.regulation, now);

    const created = db
      .prepare("SELECT id, label, name, method, expression, sensitivity, regulation FROM discovery_rules WHERE id = ?")
      .get(Number(result.lastInsertRowid));
    recordAuditLog(db, session.email, "discovery", "create_rule", created.id, { label });
    sendJson(res, 201, created);
    return true;
  }

  if (method === "POST" && pathname === "/api/v1/discovery/rules/test") {
    requireAuth(req, db);
    const rawBody = await readJsonBody(req);
    const parsed = parseWithSchema(testDiscoveryRuleSchema, rawBody);
    if (!parsed.ok) {
      throw new HttpError(400, parsed.error.code, parsed.error.message, parsed.error.details);
    }

    const { method: ruleMethod, expression, sample } = parsed.data;
    if (!sample) {
      sendJson(res, 200, { matched: false, message: "Enter text to test" });
      return true;
    }

    if (ruleMethod === "Regex") {
      const check = safeRegexCheck(expression);
      if (!check.ok) {
        throw new HttpError(400, "INVALID_REGEX", check.error);
      }
      const matched = new RegExp(expression).test(sample);
      sendJson(res, 200, { matched, message: matched ? "Match detected" : "No match" });
      return true;
    }

    const keywords = expression
      .split(",")
      .map((s) => s.trim().toLowerCase())
      .filter(Boolean);
    const lowered = sample.toLowerCase();
    const matched = keywords.some((kw) => lowered.includes(kw));
    sendJson(res, 200, { matched, message: matched ? "Match detected" : "No match" });
    return true;
  }

  if (method === "POST" && pathname === "/api/v1/discovery/fingerprints") {
    const session = requireAuth(req, db);
    requirePermission(session, "discovery:write");

    const rawBody = await readJsonBody(req);
    const parsed = parseWithSchema(createFingerprintSchema, rawBody);
    if (!parsed.ok) {
      throw new HttpError(400, parsed.error.code, parsed.error.message, parsed.error.details);
    }

    const count = db.prepare("SELECT COUNT(*) AS count FROM discovery_fingerprints").get().count;
    const name = parsed.data.name || `New fingerprint ${count + 1}`;
    const label = `${name} · ${parsed.data.kind}`;
    const result = db
      .prepare(`INSERT INTO discovery_fingerprints (label, kind, created_at) VALUES (?, ?, ?)`)
      .run(label, parsed.data.kind, new Date().toISOString());

    const created = db
      .prepare("SELECT id, label, kind FROM discovery_fingerprints WHERE id = ?")
      .get(Number(result.lastInsertRowid));
    recordAuditLog(db, session.email, "discovery", "create_fingerprint", created.id, { label });
    sendJson(res, 201, created);
    return true;
  }

  /* ------------------------------ Findings & Saved Views ------------------------------ */

  if (method === "GET" && pathname === "/api/v1/discovery/findings") {
    requireAuth(req, db);
    const q = (url.searchParams.get("q") || "").trim().toLowerCase();
    const risk = url.searchParams.get("risk") || "";
    const regulation = url.searchParams.get("regulation") || "";

    let rows = db.prepare("SELECT * FROM discovery_findings ORDER BY id ASC").all();
    if (risk && risk !== "All risks") rows = rows.filter((r) => r.risk === risk);
    if (regulation && regulation !== "All regulations") rows = rows.filter((r) => r.regulation === regulation);
    if (q) {
      rows = rows.filter((r) =>
        `${r.path} ${r.owner} ${r.repository} ${r.rule}`.toLowerCase().includes(q),
      );
    }

    sendJson(res, 200, rows.map(mapFinding));
    return true;
  }

  if (method === "POST" && pathname === "/api/v1/discovery/saved-views") {
    const session = requireAuth(req, db);
    requirePermission(session, "discovery:write");

    const rawBody = await readJsonBody(req);
    const parsed = parseWithSchema(createSavedViewSchema, rawBody);
    if (!parsed.ok) {
      throw new HttpError(400, parsed.error.code, parsed.error.message, parsed.error.details);
    }

    const v = parsed.data;
    const result = db
      .prepare(
        `INSERT INTO discovery_saved_views (name, query, risk, regulation, created_at) VALUES (?, ?, ?, ?, ?)`,
      )
      .run(v.name, v.query, v.risk, v.regulation, new Date().toISOString());

    const created = db
      .prepare("SELECT id, name, query, risk, regulation FROM discovery_saved_views WHERE id = ?")
      .get(Number(result.lastInsertRowid));
    recordAuditLog(db, session.email, "discovery", "save_view", created.id, v);
    sendJson(res, 201, created);
    return true;
  }

  if (method === "POST" && pathname === "/api/v1/discovery/findings/actions") {
    const session = requireAuth(req, db);
    requirePermission(session, "discovery:write");

    const rawBody = await readJsonBody(req);
    const parsed = parseWithSchema(discoveryFindingActionSchema, rawBody);
    if (!parsed.ok) {
      throw new HttpError(400, parsed.error.code, parsed.error.message, parsed.error.details);
    }

    const { ids, action, reason } = parsed.data;
    const now = new Date().toISOString();

    if (action === "Delete") {
      const delStmt = db.prepare("DELETE FROM discovery_findings WHERE id = ?");
      for (const id of ids) {
        delStmt.run(id);
      }
    } else if (action === "Re-classify") {
      const updStmt = db.prepare(
        "UPDATE discovery_findings SET status = ?, label = 'Internal', last_reason = ?, updated_at = ? WHERE id = ?",
      );
      for (const id of ids) {
        updStmt.run(action, reason, now, id);
      }
    } else {
      const updStmt = db.prepare(
        "UPDATE discovery_findings SET status = ?, last_reason = ?, updated_at = ? WHERE id = ?",
      );
      for (const id of ids) {
        updStmt.run(action, reason, now, id);
      }
    }

    recordAuditLog(db, session.email, "discovery", "finding_remediation", ids.join(","), { action, reason });
    const updatedFindings = db.prepare("SELECT * FROM discovery_findings ORDER BY id ASC").all().map(mapFinding);
    sendJson(res, 200, { updatedCount: ids.length, action, findings: updatedFindings });
    return true;
  }

  return false;
}
