import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { generateTotpCode } from "./security.mjs";
import { createDlpBackend } from "./server.mjs";

async function startTestServer(dbPath = ":memory:") {
  const app = createDlpBackend({ dbPath });
  await new Promise((resolve) => app.server.listen(0, "127.0.0.1", resolve));
  const address = app.server.address();
  const baseUrl = `http://127.0.0.1:${address.port}`;
  return { ...app, baseUrl };
}

async function apiFetch(baseUrl, route, { method = "GET", token, body, headers = {} } = {}) {
  const reqHeaders = { ...headers };
  if (body !== undefined && !reqHeaders["Content-Type"]) {
    reqHeaders["Content-Type"] = "application/json";
  }
  if (token) {
    reqHeaders.Authorization = `Bearer ${token}`;
  }
  const res = await fetch(`${baseUrl}${route}`, {
    method,
    headers: reqHeaders,
    body: typeof body === "string" ? body : body !== undefined ? JSON.stringify(body) : undefined,
  });
  const text = await res.text();
  let json = null;
  try {
    json = text ? JSON.parse(text) : null;
  } catch {
    json = text;
  }
  return { status: res.status, headers: res.headers, json };
}

async function registerAndAuthenticate(baseUrl, existingCreds = null) {
  const email = existingCreds ? existingCreds.email : `analyst-${crypto.randomUUID().slice(0, 8)}@aepttas.local`;
  const password = existingCreds ? existingCreds.password : `P@ss-${crypto.randomUUID()}`;
  let totpSecret = existingCreds ? existingCreds.totpSecret : null;

  if (!existingCreds) {
    const reg = await apiFetch(baseUrl, "/api/v1/auth/register", {
      method: "POST",
      body: { name: "Security Analyst", email, password },
    });
    assert.equal(reg.status, 201);
    assert.ok(reg.json.totpSecret);
    totpSecret = reg.json.totpSecret;
  }

  const login = await apiFetch(baseUrl, "/api/v1/auth/login", {
    method: "POST",
    body: { email, password },
  });
  assert.equal(login.status, 200);
  assert.equal(login.json.mfaRequired, true);
  assert.ok(login.json.mfaToken);

  // Ensure MFA challenge token alone cannot access protected endpoints
  const blocked = await apiFetch(baseUrl, "/api/v1/classifications", { token: login.json.mfaToken });
  assert.equal(blocked.status, 401);

  // Ensure an arbitrary 6-digit code that does not match TOTP is rejected
  const validTotp = generateTotpCode(totpSecret);
  const wrongTotp = validTotp === "000000" ? "999999" : "000000";
  const badMfa = await apiFetch(baseUrl, "/api/v1/auth/mfa", {
    method: "POST",
    body: { mfaToken: login.json.mfaToken, code: wrongTotp },
  });
  assert.equal(badMfa.status, 401);
  assert.equal(badMfa.json.error.code, "INVALID_MFA_CODE");

  const mfa = await apiFetch(baseUrl, "/api/v1/auth/mfa", {
    method: "POST",
    body: { mfaToken: login.json.mfaToken, code: validTotp },
  });
  assert.equal(mfa.status, 200);
  assert.ok(mfa.json.token);
  assert.equal(mfa.json.user.email, email);
  return { token: mfa.json.token, creds: { email, password, totpSecret } };
}

test("security headers, CORS, registration, real TOTP MFA, console init, and logout revocation", async () => {
  const srv = await startTestServer();
  try {
    const health = await apiFetch(srv.baseUrl, "/api/v1/health");
    assert.equal(health.status, 200);
    assert.equal(health.json.status, "ok");
    assert.equal(health.headers.get("x-content-type-options"), "nosniff");
    assert.equal(health.headers.get("x-frame-options"), "DENY");

    // Verify no pre-seeded user exists in database
    const userCount = srv.db.prepare("SELECT COUNT(*) AS count FROM users").get().count;
    assert.equal(userCount, 0);

    // Unauthenticated call must fail with 401
    const unauth = await apiFetch(srv.baseUrl, "/api/v1/classifications");
    assert.equal(unauth.status, 401);
    assert.equal(unauth.json.error.code, "UNAUTHORIZED");

    // Disallowed origin preflight blocked
    const badCors = await fetch(`${srv.baseUrl}/api/v1/classifications`, {
      method: "OPTIONS",
      headers: { Origin: "https://evil.example.com" },
    });
    assert.equal(badCors.status, 403);

    // Allowed origin preflight succeeds
    const goodCors = await fetch(`${srv.baseUrl}/api/v1/classifications`, {
      method: "OPTIONS",
      headers: { Origin: "http://localhost:3000" },
    });
    assert.equal(goodCors.status, 204);
    assert.equal(goodCors.headers.get("access-control-allow-origin"), "http://localhost:3000");

    // Console session init works for allowed origin without hardcoded credentials
    const consoleInit = await apiFetch(srv.baseUrl, "/api/v1/auth/session/init", {
      method: "POST",
      headers: { Origin: "http://localhost:3000" },
      body: {},
    });
    assert.equal(consoleInit.status, 200);
    assert.equal(consoleInit.json.authenticated, true);
    assert.ok(consoleInit.json.token);

    // Full registration + real TOTP MFA + wrong password check + logout revocation
    const { token, creds } = await registerAndAuthenticate(srv.baseUrl);

    const badLogin = await apiFetch(srv.baseUrl, "/api/v1/auth/login", {
      method: "POST",
      body: { email: creds.email, password: "incorrect-password-value" },
    });
    assert.equal(badLogin.status, 401);

    const sessionRes = await apiFetch(srv.baseUrl, "/api/v1/auth/session", { token });
    assert.equal(sessionRes.status, 200);
    assert.equal(sessionRes.json.authenticated, true);

    const logoutRes = await apiFetch(srv.baseUrl, "/api/v1/auth/logout", { method: "POST", token });
    assert.equal(logoutRes.status, 200);
    assert.equal(logoutRes.json.revoked, true);

    const reused = await apiFetch(srv.baseUrl, "/api/v1/classifications", { token });
    assert.equal(reused.status, 401);
  } finally {
    await srv.close();
  }
});

test("input validation and error handling across endpoints", async () => {
  const srv = await startTestServer();
  try {
    const { token } = await registerAndAuthenticate(srv.baseUrl);

    // Wrong Content-Type
    const wrongType = await apiFetch(srv.baseUrl, "/api/v1/classifications", {
      method: "POST",
      token,
      headers: { "Content-Type": "text/plain" },
      body: "hello",
    });
    assert.equal(wrongType.status, 415);

    // Malformed JSON
    const badJson = await apiFetch(srv.baseUrl, "/api/v1/classifications", {
      method: "POST",
      token,
      headers: { "Content-Type": "application/json" },
      body: "{bad json",
    });
    assert.equal(badJson.status, 400);
    assert.equal(badJson.json.error.code, "INVALID_JSON");

    // Zod validation error (name too short + invalid sensitivity)
    const badClass = await apiFetch(srv.baseUrl, "/api/v1/classifications", {
      method: "POST",
      token,
      body: { name: "ab", sensitivity: "TopSecret" },
    });
    assert.equal(badClass.status, 400);
    assert.equal(badClass.json.error.code, "VALIDATION_ERROR");

    // ReDoS regex rejection in Discovery rules
    const redosRule = await apiFetch(srv.baseUrl, "/api/v1/discovery/rules", {
      method: "POST",
      token,
      body: {
        name: "Unsafe rule",
        method: "Regex",
        expression: "(a+)+",
        sensitivity: "Restricted",
        regulation: "GDPR",
      },
    });
    assert.equal(redosRule.status, 400);
    assert.equal(redosRule.json.error.code, "INVALID_REGEX");
  } finally {
    await srv.close();
  }
});

test("Module 1 (Data Classification) CRUD, scan, and summary", async () => {
  const srv = await startTestServer();
  try {
    const { token } = await registerAndAuthenticate(srv.baseUrl);

    const list = await apiFetch(srv.baseUrl, "/api/v1/classifications", { token });
    assert.equal(list.status, 200);
    assert.equal(list.json.length, 6);

    const created = await apiFetch(srv.baseUrl, "/api/v1/classifications", {
      method: "POST",
      token,
      body: {
        name: "Taxpayer Identification",
        description: "TIN and tax filing numbers",
        source: "Tax Vault",
        owner: "Finance",
        sensitivity: "Restricted",
        method: "Pattern rules",
        scope: "Cloud repositories",
        patterns: "TIN, W-9",
      },
    });
    assert.equal(created.status, 201);
    assert.equal(created.json.name, "Taxpayer Identification");

    const toggled = await apiFetch(srv.baseUrl, `/api/v1/classifications/${created.json.id}`, {
      method: "PATCH",
      token,
      body: { active: false },
    });
    assert.equal(toggled.status, 200);
    assert.equal(toggled.json.active, false);

    const scanned = await apiFetch(srv.baseUrl, `/api/v1/classifications/${created.json.id}/scan`, {
      method: "POST",
      token,
      body: {},
    });
    assert.equal(scanned.status, 200);
    assert.equal(scanned.json.scanned, "Just now");

    const summary = await apiFetch(srv.baseUrl, "/api/v1/classifications/summary", { token });
    assert.equal(summary.status, 200);
    assert.ok(summary.json.metrics.classifiedRecords);

    const deleted = await apiFetch(srv.baseUrl, `/api/v1/classifications/${created.json.id}`, {
      method: "DELETE",
      token,
    });
    assert.equal(deleted.status, 200);
    assert.equal(deleted.json.deleted, true);
  } finally {
    await srv.close();
  }
});

test("Module 2 (Data Discovery) repositories, precision, scans, rules, and findings", async () => {
  const srv = await startTestServer();
  try {
    const { token } = await registerAndAuthenticate(srv.baseUrl);

    const ws = await apiFetch(srv.baseUrl, "/api/v1/discovery/workspace", { token });
    assert.equal(ws.status, 200);
    assert.equal(ws.json.repositories.length, 5);
    assert.equal(ws.json.findings.length, 6);

    // Create repository with write-only credential; ensure credential is NOT returned
    const repo = await apiFetch(srv.baseUrl, "/api/v1/discovery/repositories", {
      method: "POST",
      token,
      body: { type: "Database", name: "Audit Warehouse", owner: "Security", credential: crypto.randomUUID() },
    });
    assert.equal(repo.status, 201);
    assert.equal(repo.json.credentialConfigured, true);
    assert.equal(repo.json.credential, undefined);
    assert.equal(repo.json.credential_hash, undefined);

    // Update precision settings
    const prec = await apiFetch(srv.baseUrl, "/api/v1/discovery/precision/settings", {
      method: "PUT",
      token,
      body: {
        engine: "Regex only",
        threshold: 90,
        exclusions: { test: true, mock: true, samples: true, staging: true },
        validation: { proximity: true, luhn: true },
      },
    });
    assert.equal(prec.status, 200);
    assert.equal(prec.json.threshold, 90);

    // Start & control scan
    const scanStart = await apiFetch(srv.baseUrl, "/api/v1/discovery/scans", {
      method: "POST",
      token,
      body: { profileName: "PCI Audit", target: "Finance Data Lake" },
    });
    assert.equal(scanStart.status, 201);
    assert.equal(scanStart.json.state, "Running");

    const scanAdv = await apiFetch(srv.baseUrl, `/api/v1/discovery/scans/${scanStart.json.id}`, {
      method: "PATCH",
      token,
      body: { command: "advance" },
    });
    assert.equal(scanAdv.status, 200);
    assert.equal(scanAdv.json.progress, 40);

    // Finding remediation
    const act = await apiFetch(srv.baseUrl, "/api/v1/discovery/findings/actions", {
      method: "POST",
      token,
      body: { ids: ["F-1024"], action: "Quarantined", reason: "External share revoked by analyst" },
    });
    assert.equal(act.status, 200);
    const updatedFinding = act.json.findings.find((f) => f.id === "F-1024");
    assert.equal(updatedFinding.status, "Quarantined");
  } finally {
    await srv.close();
  }
});

test("Module 3 (Data Lineage) provenance, flow actions, and incident creation + DB persistence across restarts", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "dlp-test-"));
  const dbPath = path.join(tmpDir, "dlp.db");

  let srv = await startTestServer(dbPath);
  try {
    const { token, creds } = await registerAndAuthenticate(srv.baseUrl);

    const ws = await apiFetch(srv.baseUrl, "/api/v1/lineage/workspace", { token });
    assert.equal(ws.status, 200);
    assert.equal(ws.json.flows.length, 3);
    assert.equal(ws.json.provenance.length, 4);

    // Raise incident from provenance flow L-03
    const prov = await apiFetch(srv.baseUrl, "/api/v1/lineage/provenance/L-03", {
      method: "PATCH",
      token,
      body: { action: "raise_incident", reason: "Unverified upload to personal cloud" },
    });
    assert.equal(prov.status, 200);
    assert.equal(prov.json.item.resolution, "Incident raised");
    assert.ok(prov.json.incidentId);

    // Verify incident was persisted in /api/v1/incidents
    const incs = await apiFetch(srv.baseUrl, "/api/v1/incidents", { token });
    assert.equal(incs.status, 200);
    assert.ok(incs.json.some((i) => i.id === prov.json.incidentId));

    // Close and restart backend using same SQLite file to verify persistence
    await srv.close();
    srv = await startTestServer(dbPath);
    const { token: token2 } = await registerAndAuthenticate(srv.baseUrl, creds);

    const wsAfter = await apiFetch(srv.baseUrl, "/api/v1/lineage/workspace", { token: token2 });
    assert.equal(wsAfter.status, 200);
    const l03 = wsAfter.json.provenance.find((p) => p.id === "L-03");
    assert.equal(l03.resolution, "Incident raised");
  } finally {
    await srv.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
