import { parseCookies, verifyToken } from "./security.mjs";

export const MAX_BODY_BYTES = 262_144; // 256 KB

export class HttpError extends Error {
  constructor(status, code, message, details = undefined) {
    super(message);
    this.status = status;
    this.code = code;
    this.details = details;
  }
}

export function sendJson(res, status, payload, extraHeaders = {}) {
  const body = JSON.stringify(payload);
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    ...extraHeaders,
  });
  res.end(body);
}

export function sendError(res, status, code, message, details = undefined) {
  sendJson(res, status, {
    error: {
      code,
      message,
      ...(details ? { details } : {}),
    },
  });
}

export async function readJsonBody(req) {
  const contentType = req.headers["content-type"] || "";
  if (!contentType.toLowerCase().includes("application/json")) {
    throw new HttpError(415, "UNSUPPORTED_MEDIA_TYPE", "Content-Type must be application/json.");
  }

  return new Promise((resolve, reject) => {
    const chunks = [];
    let totalBytes = 0;

    req.on("data", (chunk) => {
      totalBytes += chunk.length;
      if (totalBytes > MAX_BODY_BYTES) {
        req.destroy();
        reject(new HttpError(413, "PAYLOAD_TOO_LARGE", "Request body exceeds 256 KB limit."));
        return;
      }
      chunks.push(chunk);
    });

    req.on("end", () => {
      const raw = Buffer.concat(chunks).toString("utf8").trim();
      if (!raw) {
        reject(new HttpError(400, "INVALID_JSON", "Request body cannot be empty."));
        return;
      }
      try {
        resolve(JSON.parse(raw));
      } catch {
        reject(new HttpError(400, "INVALID_JSON", "Malformed JSON request body."));
      }
    });

    req.on("error", () => {
      reject(new HttpError(400, "READ_ERROR", "Unable to read request body."));
    });
  });
}

export function extractBearerOrCookieToken(req) {
  const authHeader = req.headers.authorization;
  if (typeof authHeader === "string" && authHeader.startsWith("Bearer ")) {
    const token = authHeader.slice(7).trim();
    if (token) return token;
  }
  const cookies = parseCookies(req.headers.cookie);
  return cookies.aepttas_session || null;
}

export function authenticateRequest(req, db) {
  const token = extractBearerOrCookieToken(req);
  if (!token) return null;

  const claims = verifyToken(token);
  if (!claims || claims.purpose !== "access" || typeof claims.sub !== "string" || typeof claims.jti !== "string") {
    return null;
  }

  // Purge expired revocations opportunistically
  const nowSec = Math.floor(Date.now() / 1000);
  db.prepare("DELETE FROM revoked_tokens WHERE expires_at <= ?").run(nowSec);

  const revoked = db.prepare("SELECT jti FROM revoked_tokens WHERE jti = ?").get(claims.jti);
  if (revoked) return null;

  if (claims.sessionType === "console") {
    return {
      email: claims.sub,
      name: typeof claims.name === "string" ? claims.name : "SecOps Console",
      role: typeof claims.role === "string" ? claims.role : "Principal SecOps",
      initials: typeof claims.initials === "string" ? claims.initials : "SC",
      permissions: Array.isArray(claims.permissions) ? claims.permissions : [],
      sessionType: "console",
      jti: claims.jti,
      exp: claims.exp,
    };
  }

  const user = db
    .prepare("SELECT email, name, role, initials, permissions_json FROM users WHERE email = ?")
    .get(claims.sub);
  if (!user) return null;

  return {
    email: user.email,
    name: user.name,
    role: user.role,
    initials: user.initials,
    permissions: JSON.parse(user.permissions_json),
    sessionType: "user",
    jti: claims.jti,
    exp: claims.exp,
  };
}

export function requireAuth(req, db) {
  const session = authenticateRequest(req, db);
  if (!session) {
    throw new HttpError(401, "UNAUTHORIZED", "Valid authentication token is required.");
  }
  return session;
}

export function requirePermission(session, permission) {
  if (!session.permissions.includes(permission)) {
    throw new HttpError(403, "FORBIDDEN", `Missing required permission: ${permission}`);
  }
}

export function formatTimeAgoLabel() {
  return "Just now";
}
