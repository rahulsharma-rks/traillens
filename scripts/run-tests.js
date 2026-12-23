// Runs every test/*.test.js with Node's built-in test runner (works on Node 18+ and on Windows, no globbing).
const fs = require("fs");
const path = require("path");
const { spawnSync } = require("child_process");
const dir = path.join(__dirname, "..", "test");
const files = fs
  .readdirSync(dir)
  .filter((f) => f.endsWith(".test.js"))
  .sort()
  .map((f) => path.join("test", f));
const r = spawnSync(process.execPath, ["--test", ...process.argv.slice(2), ...files], {
  stdio: "inherit",
  cwd: path.join(__dirname, ".."),
});
process.exit(r.status === null ? 1 : r.status);
