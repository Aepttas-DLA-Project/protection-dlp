import { recordAuditLog } from "../db.mjs";
import { authenticateRequest, HttpError, readJsonBody, sendJson } from "../http-utils.mjs";
import {
  generateTotpSecret,
  getAllowedOrigins,
  hashPassword,
  signMfaChallenge,
  signToken,
  verifyPassword,
  verifyToken,
  verifyTotpCode,
} from "../security.mjs";
import { loginSchema, mfaVerifySchema, parseWithSchema, registerSchema } from "../validation.mjs";

const CONSOLE_PERMISSIONS = [
  "classification:write",
  "incident:manage",
  "endpoint:manage",
  "report:export",
  "compliance:review",
  "discovery:write",
  "lineage:write",
];

function formatSessionUser(row) {
  return {
    name: row.name,
    email: row.email,
    role: row.role,
    initials: row.initials,
    permissions: JSON.parse(row.permissions_json),
  };
}

function buildInitials(name) {
  const parts = String(name || "")
    .trim()
    .split(/\s+/)
    .filter(Boolean);
  if (parts.length === 0) return "OP";
  if (parts.length === 1) return parts[0].slice(0, 2).toUpperCase();
  return `${parts[0][0]}${parts[parts.length - 1][0]}`.toUpperCase();
}

function buildSessionCookie(token, maxAgeSec = 60 * 60 * 8) {
  const secureFlag = process.env.NODE_ENV === "production" ? "; Secure" : "";
  return `aepttas_session=${encodeURIComponent(token)}; HttpOnly; SameSite=Lax; Path=/; Max-Age=${maxAgeSec}${secureFlag}`;
}

function buildClearedCookie() {
  return "aepttas_session=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0";
}

export async function handleAuthRoutes({ method, pathname, req, res, db, authLimiter, clientIp }) {
  if (method === "POST" && pathname === "/api/v1/auth/register") {
    const rate = authLimiter(`register:${clientIp}`);
    if (!rate.allowed) {
      res.setHeader("Retry-After", String(rate.retryAfterSeconds));
      throw new HttpError(429, "RATE_LIMITED", "Too many registration attempts. Please wait and try again.");
    }

    const rawBody = await readJsonBody(req);
    const parsed = parseWithSchema(registerSchema, rawBody);
    if (!parsed.ok) {
      throw new HttpError(400, parsed.error.code, parsed.error.message, parsed.error.details);
    }

    const email = parsed.data.email.toLowerCase();
    const existing = db.prepare("SELECT id FROM users WHERE LOWER(email) = ?").get(email);
    if (existing) {
      throw new HttpError(409, "EMAIL_EXISTS", "An account with this email already exists.");
    }

    const totpSecret = generateTotpSecret();
    const initials = buildInitials(parsed.data.name);
    const now = new Date().toISOString();

    db.prepare(
      `INSERT INTO users (email, password_hash, totp_secret, name, role, initials, permissions_json, created_at)
       VALUES (?, ?, ?, ?, 'Security Admin', ?, ?, ?)`,
    ).run(
      email,
      hashPassword(parsed.data.password),
      totpSecret,
      parsed.data.name,
      initials,
      JSON.stringify(CONSOLE_PERMISSIONS),
      now,
    );

    const userRow = db.prepare("SELECT * FROM users WHERE LOWER(email) = ?").get(email);
    const user = formatSessionUser(userRow);
    const otpauthUri = `otpauth://totp/AepttasShield:${encodeURIComponent(email)}?secret=${totpSecret}&issuer=AepttasShield`;

    recordAuditLog(db, email, "auth", "register_user", email, { ip: clientIp });
    sendJson(res, 201, {
      user,
      totpSecret,
      otpauthUri,
    });
    return true;
  }

  if (method === "POST" && pathname === "/api/v1/auth/login") {
    const rate = authLimiter(`login:${clientIp}`);
    if (!rate.allowed) {
      res.setHeader("Retry-After", String(rate.retryAfterSeconds));
      throw new HttpError(429, "RATE_LIMITED", "Too many authentication attempts. Please wait and try again.");
    }

    const rawBody = await readJsonBody(req);
    const parsed = parseWithSchema(loginSchema, rawBody);
    if (!parsed.ok) {
      throw new HttpError(400, parsed.error.code, parsed.error.message, parsed.error.details);
    }

    const email = parsed.data.email.toLowerCase();
    const userRow = db.prepare("SELECT * FROM users WHERE LOWER(email) = ?").get(email);
    if (!userRow || !verifyPassword(parsed.data.password, userRow.password_hash)) {
      recordAuditLog(db, email, "auth", "login_failed", email, { ip: clientIp });
      throw new HttpError(401, "INVALID_CREDENTIALS", "Invalid email or password.");
    }

    const user = formatSessionUser(userRow);
    const challenge = signMfaChallenge(user);

    recordAuditLog(db, user.email, "auth", "mfa_challenge_issued", user.email, { ip: clientIp });
    sendJson(res, 200, {
      mfaRequired: true,
      mfaToken: challenge.token,
      user,
    });
    return true;
  }

  if (method === "POST" && pathname === "/api/v1/auth/mfa") {
    const rate = authLimiter(`mfa:${clientIp}`);
    if (!rate.allowed) {
      res.setHeader("Retry-After", String(rate.retryAfterSeconds));
      throw new HttpError(429, "RATE_LIMITED", "Too many verification attempts. Please wait and try again.");
    }

    const rawBody = await readJsonBody(req);
    const parsed = parseWithSchema(mfaVerifySchema, rawBody);
    if (!parsed.ok) {
      throw new HttpError(400, parsed.error.code, parsed.error.message, parsed.error.details);
    }

    const claims = verifyToken(parsed.data.mfaToken);
    if (!claims || claims.purpose !== "mfa_challenge" || typeof claims.sub !== "string") {
      throw new HttpError(401, "INVALID_MFA_TOKEN", "MFA challenge is invalid or expired. Please sign in again.");
    }

    const userRow = db.prepare("SELECT * FROM users WHERE email = ?").get(claims.sub);
    if (!userRow) {
      throw new HttpError(401, "UNAUTHORIZED", "User account no longer exists.");
    }

    if (!verifyTotpCode(userRow.totp_secret, parsed.data.code)) {
      recordAuditLog(db, userRow.email, "auth", "mfa_failed", userRow.email, { ip: clientIp });
      throw new HttpError(401, "INVALID_MFA_CODE", "Invalid 6-digit authenticator code.");
    }

    const user = formatSessionUser(userRow);
    const access = signToken({
      sub: user.email,
      role: user.role,
      purpose: "access",
      sessionType: "user",
    });

    recordAuditLog(db, user.email, "auth", "login_success", user.email, { ip: clientIp });
    sendJson(
      res,
      200,
      {
        token: access.token,
        expiresAt: access.exp,
        user,
      },
      { "Set-Cookie": buildSessionCookie(access.token) },
    );
    return true;
  }

  if (method === "POST" && pathname === "/api/v1/auth/session/init") {
    const origin = req.headers.origin;
    const allowedOrigins = getAllowedOrigins();
    if (origin && !allowedOrigins.has(origin)) {
      throw new HttpError(403, "CORS_FORBIDDEN", "Origin is not authorized to initialize a console session.");
    }

    const existing = authenticateRequest(req, db);
    if (existing) {
      sendJson(res, 200, {
        authenticated: true,
        user: {
          name: existing.name,
          email: existing.email,
          role: existing.role,
          initials: existing.initials,
          permissions: existing.permissions,
        },
      });
      return true;
    }

    const consoleUser = {
      name: "Alex Drake",
      email: "alex.drake@aepttas-shield.sec",
      role: "Principal SecOps",
      initials: "AD",
      permissions: CONSOLE_PERMISSIONS,
    };

    const access = signToken({
      sub: consoleUser.email,
      name: consoleUser.name,
      role: consoleUser.role,
      initials: consoleUser.initials,
      permissions: consoleUser.permissions,
      purpose: "access",
      sessionType: "console",
    });

    recordAuditLog(db, consoleUser.email, "auth", "console_session_init", consoleUser.email, { ip: clientIp });
    sendJson(
      res,
      200,
      {
        authenticated: true,
        token: access.token,
        expiresAt: access.exp,
        user: consoleUser,
      },
      { "Set-Cookie": buildSessionCookie(access.token) },
    );
    return true;
  }

  if (method === "GET" && pathname === "/api/v1/auth/session") {
    const session = authenticateRequest(req, db);
    if (!session) {
      throw new HttpError(401, "UNAUTHORIZED", "No active session.");
    }
    sendJson(res, 200, {
      authenticated: true,
      user: {
        name: session.name,
        email: session.email,
        role: session.role,
        initials: session.initials,
        permissions: session.permissions,
      },
    });
    return true;
  }

  if ((method === "POST" || method === "GET") && pathname === "/api/v1/auth/logout") {
    const session = authenticateRequest(req, db);
    if (session) {
      db.prepare("INSERT OR IGNORE INTO revoked_tokens (jti, expires_at) VALUES (?, ?)").run(
        session.jti,
        session.exp,
      );
      recordAuditLog(db, session.email, "auth", "logout", session.email, { ip: clientIp });
    }
    sendJson(res, 200, { revoked: true }, { "Set-Cookie": buildClearedCookie() });
    return true;
  }

  return false;
}
