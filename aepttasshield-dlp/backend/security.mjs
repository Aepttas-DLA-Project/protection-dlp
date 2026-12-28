import crypto from "node:crypto";

const DEFAULT_SECRET = (() => {
  // Use configured secret in production; generate ephemeral runtime secret if unset so no static hardcoded key is trusted blindly
  if (process.env.DLP_JWT_SECRET && process.env.DLP_JWT_SECRET.length >= 32) {
    return process.env.DLP_JWT_SECRET;
  }
  return crypto.randomBytes(32).toString("hex");
})();

const TOKEN_TTL_SECONDS = Number(process.env.DLP_TOKEN_TTL_SECONDS || 60 * 60 * 8); // 8 hours
const MFA_CHALLENGE_TTL_SECONDS = 300; // 5 minutes
const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

export function generateTotpSecret(byteLength = 20) {
  const bytes = crypto.randomBytes(byteLength);
  let bits = 0;
  let value = 0;
  let output = "";
  for (const byte of bytes) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      output += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    output += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  }
  return output;
}

function decodeBase32(input) {
  const clean = String(input || "")
    .toUpperCase()
    .replace(/=+$/, "")
    .replace(/\s+/g, "");
  let bits = 0;
  let value = 0;
  const out = [];
  for (const ch of clean) {
    const idx = BASE32_ALPHABET.indexOf(ch);
    if (idx === -1) continue;
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Buffer.from(out);
}

export function generateTotpCode(secretBase32, timestampMs = Date.now(), stepSeconds = 30) {
  const key = decodeBase32(secretBase32);
  const counter = Math.floor(timestampMs / 1000 / stepSeconds);
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(BigInt(counter), 0);
  const hmac = crypto.createHmac("sha1", key).update(msg).digest();
  const offset = hmac[hmac.length - 1] & 0x0f;
  const binary =
    ((hmac[offset] & 0x7f) << 24) |
    ((hmac[offset + 1] & 0xff) << 16) |
    ((hmac[offset + 2] & 0xff) << 8) |
    (hmac[offset + 3] & 0xff);
  return String(binary % 1_000_000).padStart(6, "0");
}

export function verifyTotpCode(secretBase32, code, timestampMs = Date.now(), windowSteps = 1) {
  if (typeof secretBase32 !== "string" || !secretBase32 || typeof code !== "string" || !/^\d{6}$/.test(code)) {
    return false;
  }
  const codeBuf = Buffer.from(code, "utf8");
  for (let offset = -windowSteps; offset <= windowSteps; offset++) {
    const expected = generateTotpCode(secretBase32, timestampMs + offset * 30_000);
    const expectedBuf = Buffer.from(expected, "utf8");
    if (crypto.timingSafeEqual(codeBuf, expectedBuf)) {
      return true;
    }
  }
  return false;
}

export function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString("hex");
  const derived = crypto.scryptSync(password, salt, 64).toString("hex");
  return `scrypt$${salt}$${derived}`;
}

export function verifyPassword(password, storedHash) {
  if (typeof storedHash !== "string" || !storedHash.startsWith("scrypt$")) {
    return false;
  }
  const parts = storedHash.split("$");
  if (parts.length !== 3) return false;
  const [, salt, hashHex] = parts;
  if (!salt || !hashHex) return false;
  const expectedBuf = Buffer.from(hashHex, "hex");
  const actualBuf = crypto.scryptSync(password, salt, 64);
  if (expectedBuf.length !== actualBuf.length) return false;
  return crypto.timingSafeEqual(expectedBuf, actualBuf);
}

export function hashSecret(secretValue) {
  const salt = crypto.randomBytes(12).toString("hex");
  const digest = crypto.createHmac("sha256", DEFAULT_SECRET).update(`${salt}:${secretValue}`).digest("hex");
  return `hmac$${salt}$${digest}`;
}

function base64UrlEncode(input) {
  const buf = typeof input === "string" ? Buffer.from(input, "utf8") : input;
  return buf.toString("base64url");
}

function base64UrlDecode(str) {
  return Buffer.from(str, "base64url").toString("utf8");
}

export function signToken(payload, ttlSeconds = TOKEN_TTL_SECONDS) {
  const now = Math.floor(Date.now() / 1000);
  const fullPayload = {
    ...payload,
    iat: now,
    exp: now + ttlSeconds,
    jti: crypto.randomUUID(),
  };
  const header = base64UrlEncode(JSON.stringify({ alg: "HS256", typ: "JWT" }));
  const body = base64UrlEncode(JSON.stringify(fullPayload));
  const signature = crypto
    .createHmac("sha256", DEFAULT_SECRET)
    .update(`${header}.${body}`)
    .digest("base64url");
  return {
    token: `${header}.${body}.${signature}`,
    jti: fullPayload.jti,
    exp: fullPayload.exp,
  };
}

export function signMfaChallenge(user) {
  return signToken(
    {
      sub: user.email,
      purpose: "mfa_challenge",
    },
    MFA_CHALLENGE_TTL_SECONDS,
  );
}

export function verifyToken(token) {
  if (typeof token !== "string") return null;
  const parts = token.split(".");
  if (parts.length !== 3) return null;
  const [header, body, sig] = parts;
  if (!header || !body || !sig) return null;

  const expectedSig = crypto
    .createHmac("sha256", DEFAULT_SECRET)
    .update(`${header}.${body}`)
    .digest("base64url");

  const sigBuf = Buffer.from(sig);
  const expectedBuf = Buffer.from(expectedSig);
  if (sigBuf.length !== expectedBuf.length || !crypto.timingSafeEqual(sigBuf, expectedBuf)) {
    return null;
  }

  try {
    const parsedHeader = JSON.parse(base64UrlDecode(header));
    if (parsedHeader.alg !== "HS256" || parsedHeader.typ !== "JWT") return null;
    const payload = JSON.parse(base64UrlDecode(body));
    const now = Math.floor(Date.now() / 1000);
    if (typeof payload.exp !== "number" || payload.exp <= now) {
      return null;
    }
    return payload;
  } catch {
    return null;
  }
}

export function parseCookies(cookieHeader) {
  const cookies = {};
  if (!cookieHeader || typeof cookieHeader !== "string") return cookies;
  for (const part of cookieHeader.split(";")) {
    const idx = part.indexOf("=");
    if (idx === -1) continue;
    const key = part.slice(0, idx).trim();
    const val = part.slice(idx + 1).trim();
    if (key) {
      try {
        cookies[key] = decodeURIComponent(val);
      } catch {
        cookies[key] = val;
      }
    }
  }
  return cookies;
}

/**
 * Simple sliding-window in-memory rate limiter per IP + route bucket.
 */
export function createRateLimiter({ windowMs = 60_000, maxRequests = 180 } = {}) {
  const buckets = new Map();

  // Periodic cleanup of expired buckets to keep memory bounded
  const cleanup = setInterval(() => {
    const cutoff = Date.now() - windowMs;
    for (const [key, entries] of buckets.entries()) {
      const fresh = entries.filter((ts) => ts > cutoff);
      if (fresh.length === 0) buckets.delete(key);
      else buckets.set(key, fresh);
    }
  }, windowMs);
  cleanup.unref();

  return function checkLimit(key) {
    const now = Date.now();
    const cutoff = now - windowMs;
    const entries = (buckets.get(key) || []).filter((ts) => ts > cutoff);
    if (entries.length >= maxRequests) {
      buckets.set(key, entries);
      return {
        allowed: false,
        remaining: 0,
        retryAfterSeconds: Math.ceil((entries[0] + windowMs - now) / 1000),
      };
    }
    entries.push(now);
    buckets.set(key, entries);
    return {
      allowed: true,
      remaining: maxRequests - entries.length,
      retryAfterSeconds: 0,
    };
  };
}

export function getAllowedOrigins() {
  const raw = process.env.ALLOWED_ORIGINS || "http://localhost:3000,http://127.0.0.1:3000,http://localhost:5173,http://127.0.0.1:5173";
  return new Set(
    raw
      .split(",")
      .map((item) => item.trim())
      .filter(Boolean),
  );
}

export function applySecurityHeaders(res, origin, allowedOrigins) {
  if (origin && allowedOrigins.has(origin)) {
    res.setHeader("Access-Control-Allow-Origin", origin);
    res.setHeader("Access-Control-Allow-Credentials", "true");
    res.setHeader("Vary", "Origin");
  }
  res.setHeader("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type, Authorization, X-Requested-With");
  res.setHeader("Access-Control-Max-Age", "600");
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("Referrer-Policy", "no-referrer");
  res.setHeader("Cache-Control", "no-store");
  res.setHeader("Permissions-Policy", "geolocation=(), microphone=(), camera=()");
}
