const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("fs");
const path = require("path");
const { headersFor } = require("../testlib/netlify-headers");
const ROOT = path.join(__dirname, "..");

test("each page's HTTP policy is its meta policy plus frame-ancestors", () => {
  for (const f of fs.readdirSync(path.join(ROOT, "web")).filter((x) => x.endsWith(".html"))) {
    const html = fs.readFileSync(path.join(ROOT, "web", f), "utf8");
    const meta = /http-equiv="Content-Security-Policy"\s+content="([^"]+)"/.exec(html)[1];
    for (const url of [
      "/" + f,
      "/" + f.replace(".html", ""),
      ...(f === "index.html" ? ["/"] : []),
    ]) {
      const h = headersFor(url);
      assert.equal(h["Content-Security-Policy"], `${meta}; frame-ancestors 'none'`, url);
      assert.equal(h["X-Content-Type-Options"], "nosniff", url);
    }
  }
});

test("the vendored js-yaml is the exact file from the installed npm package", () => {
  const vendored = fs.readFileSync(path.join(ROOT, "web/vendor/js-yaml.min.js"));
  assert.ok(
    vendored.equals(fs.readFileSync(path.join(ROOT, "node_modules/js-yaml/dist/js-yaml.min.js"))),
    "run: cp node_modules/js-yaml/dist/js-yaml.min.js web/vendor/",
  );
  const v = JSON.parse(
    fs.readFileSync(path.join(ROOT, "node_modules/js-yaml/package.json"), "utf8"),
  ).version;
  assert.ok(
    fs.readFileSync(path.join(ROOT, "README.md"), "utf8").includes(`js-yaml ${v}`),
    `README should name js-yaml ${v}`,
  );
});

// The policy in the page makes Chrome fetch plain script tags one after another, which took seconds on a slow link.
test("scripts are deferred so they download together, except the theme, which must run before the first paint", () => {
  for (const page of ["index.html", "contact.html", "privacy.html", "thanks.html"]) {
    const html = fs.readFileSync(path.join(__dirname, "..", "web", page), "utf8");
    const plain = [...html.matchAll(/<script (?!defer )[^>]*src="([^"]+)"/g)].map((m) => m[1]);
    assert.deepEqual(plain, ["theme.js"], page);
  }
});
