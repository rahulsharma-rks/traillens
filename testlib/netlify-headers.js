// Reads the [[headers]] blocks of netlify.toml, so tests serve the pages with the headers Netlify sends.
const fs = require("fs");
const path = require("path");

const blocks = fs
  .readFileSync(path.join(__dirname, "..", "netlify.toml"), "utf8")
  .split("[[headers]]")
  .slice(1)
  .map((b) => ({
    path: /for = "([^"]+)"/.exec(b)[1],
    values: Object.fromEntries(
      [...b.matchAll(/^\s+([A-Z][A-Za-z-]+) = "([^"]*)"$/gm)].map((m) => [m[1], m[2]]),
    ),
  }));
const headersFor = (url) => {
  const p = url.split("?")[0];
  return Object.assign(
    {},
    ...blocks.filter((b) => b.path === "/*" || b.path === p).map((b) => b.values),
  );
};
module.exports = { headersFor };
