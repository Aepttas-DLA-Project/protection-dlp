import { spawn } from "node:child_process";
import path from "node:path";
import { fileURLToPath } from "node:url";

const rootDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const viteBin = path.join(rootDir, "node_modules", "vite", "bin", "vite.js");

const backend = spawn(process.execPath, ["backend/server.mjs"], {
  cwd: rootDir,
  stdio: "inherit",
});

const frontend = spawn(process.execPath, [viteBin, "dev", "--port", "3000"], {
  cwd: rootDir,
  stdio: "inherit",
});

function shutdown() {
  backend.kill("SIGTERM");
  frontend.kill("SIGTERM");
}

process.on("SIGINT", shutdown);
process.on("SIGTERM", shutdown);

backend.on("exit", (code) => {
  if (code !== null && code !== 0) {
    frontend.kill("SIGTERM");
    process.exit(code);
  }
});

frontend.on("exit", (code) => {
  backend.kill("SIGTERM");
  process.exit(code ?? 0);
});
