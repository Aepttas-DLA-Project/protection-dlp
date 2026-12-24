import { spawn } from "node:child_process";
import path from "node:path";
import { fileURLToPath } from "node:url";

const rootDir = path.dirname(fileURLToPath(import.meta.url));
const viteBin = path.join(rootDir, "node_modules", "vite", "bin", "vite.js");
const port = process.env.FRONTEND_PORT || "3000";

const frontend = spawn(process.execPath, [viteBin, "dev", "--port", port], {
  cwd: rootDir,
  stdio: "inherit",
});

function shutdown() {
  frontend.kill("SIGTERM");
}

process.on("SIGINT", shutdown);
process.on("SIGTERM", shutdown);

frontend.on("exit", (code) => {
  process.exit(code ?? 0);
});
