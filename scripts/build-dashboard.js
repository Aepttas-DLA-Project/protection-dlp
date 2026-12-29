import { readFileSync, writeFileSync } from "node:fs";
import path from "node:path";

const distDirectory = path.resolve("dist");
const entryPath = path.join(distDirectory, "index.html");
let html = readFileSync(entryPath, "utf8");

function readAsset(url) {
  const assetPath = path.join(
    distDirectory,
    url.replace(/^\/+/, "").replace(/\//g, path.sep),
  );
  return readFileSync(assetPath, "utf8");
}

function replaceRequired(pattern, replacement, description) {
  if (!pattern.test(html)) {
    throw new Error(`Could not find the ${description} in ${entryPath}`);
  }
  html = html.replace(pattern, () => replacement);
}

const moduleScript = /<script\b(?=[^>]*\btype="module")(?=[^>]*\bsrc="([^"]+\.js)")[^>]*><\/script>/;
const moduleMatch = html.match(moduleScript);
if (!moduleMatch) {
  throw new Error(`Could not find the React bundle in ${entryPath}`);
}
replaceRequired(moduleScript, `<script type="module">${readAsset(moduleMatch[1])}</script>`, "React bundle");

const stylesheet = /<link\b(?=[^>]*\bhref="([^"]+\.css)")[^>]*>/;
const stylesheetMatch = html.match(stylesheet);
if (!stylesheetMatch) {
  throw new Error(`Could not find the frontend stylesheet in ${entryPath}`);
}
replaceRequired(stylesheet, `<style>${readAsset(stylesheetMatch[1])}</style>`, "frontend stylesheet");

writeFileSync(path.resolve("dlp_dashboard.html"), html.replace(/\r\n/g, "\n"));
