import http from "node:http";
import { pathToFileURL } from "node:url";
import { createDatabase } from "./db.mjs";
import { HttpError, sendError, sendJson } from "./http-utils.mjs";
import { handleAuthRoutes } from "./routes/auth.mjs";
import { handleClassificationRoutes } from "./routes/classification.mjs";
import { handleDiscoveryRoutes } from "./routes/discovery.mjs";
import { handleLineageRoutes } from "./routes/lineage.mjs";
import { handlePlatformRoutes } from "./routes/platform.mjs";
import { applySecurityHeaders, createRateLimiter, getAllowedOrigins } from "./security.mjs";

export function createDlpBackend({ dbPath } = {}) {
  const db = createDatabase(dbPath);
  const allowedOrigins = getAllowedOrigins();
  const apiLimiter = createRateLimiter({ windowMs: 60_000, maxRequests: 300 });
  const authLimiter = createRateLimiter({ windowMs: 60_000, maxRequests: 30 });

  const server = http.createServer(async (req, res) => {
    const origin = req.headers.origin;
    applySecurityHeaders(res, origin, allowedOrigins);

    if (req.method === "OPTIONS") {
      if (origin && !allowedOrigins.has(origin)) {
        sendError(res, 403, "CORS_FORBIDDEN", "Origin is not allowed.");
        return;
      }
      res.writeHead(204);
      res.end();
      return;
    }

    const clientIp =
      (typeof req.headers["x-forwarded-for"] === "string" ? req.headers["x-forwarded-for"].split(",")[0].trim() : null) ||
      req.socket.remoteAddress ||
      "unknown";

    const rate = apiLimiter(`api:${clientIp}`);
    if (!rate.allowed) {
      res.setHeader("Retry-After", String(rate.retryAfterSeconds));
      sendError(res, 429, "RATE_LIMITED", "Too many requests. Please slow down.");
      return;
    }

    const host = req.headers.host || "localhost";
    const url = new URL(req.url || "/", `http://${host}`);
    const pathname = url.pathname.replace(/\/+$/, "") || "/";
    const method = (req.method || "GET").toUpperCase();

    try {
      if (method === "GET" && (pathname === "/health" || pathname === "/api/v1/health")) {
        sendJson(res, 200, {
          status: "ok",
          service: "aepttasshield-dlp-backend",
          timestamp: new Date().toISOString(),
        });
        return;
      }

      const ctx = { method, pathname, url, req, res, db, authLimiter, clientIp };

      if (await handleAuthRoutes(ctx)) return;
      if (await handleClassificationRoutes(ctx)) return;
      if (await handleDiscoveryRoutes(ctx)) return;
      if (await handleLineageRoutes(ctx)) return;
      if (await handlePlatformRoutes(ctx)) return;

      sendError(res, 404, "NOT_FOUND", `Route ${method} ${pathname} not found.`);
    } catch (error) {
      if (error instanceof HttpError) {
        sendError(res, error.status, error.code, error.message, error.details);
        return;
      }
      console.error("[DLP Backend Error]", error);
      sendError(res, 500, "INTERNAL_ERROR", "An unexpected server error occurred.");
    }
  });

  return {
    server,
    db,
    close: () =>
      new Promise((resolve) => {
        server.close(() => {
          db.close();
          resolve();
        });
      }),
  };
}

const isDirectExecution =
  process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href;

if (isDirectExecution) {
  const PORT = Number(process.env.PORT || 4000);
  const HOST = process.env.HOST || "127.0.0.1";
  const { server, close } = createDlpBackend();

  server.listen(PORT, HOST, () => {
    console.log(`AepttasShield DLP backend listening on http://${HOST}:${PORT}`);
  });

  const shutdown = async () => {
    await close();
    process.exit(0);
  };
  process.on("SIGINT", shutdown);
  process.on("SIGTERM", shutdown);
}
