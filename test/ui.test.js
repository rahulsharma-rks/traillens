// Browser tests for web/. Uses playwright-core with a system Chrome/Chromium; skipped if none is found.
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("fs");
const os = require("os");
const path = require("path");
const zlib = require("zlib");
const { execSync } = require("child_process");
const yaml = require("js-yaml");
const { ROOT, SAMPLE_PATH, sampleRecords, clone } = require("../testlib/helpers");

function findChrome() {
  const cands = [process.env.CHROME, "/usr/bin/google-chrome", "/usr/bin/chromium", "/usr/bin/chromium-browser",
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome", "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe"].filter(Boolean);
  for (const c of cands) if (fs.existsSync(c)) return c;
  try { return execSync("which google-chrome chromium chromium-browser 2>/dev/null", { encoding: "utf8" }).split("\n")[0] || null; } catch (e) { return null; }
}
const CHROME = findChrome();
const URL = "file://" + path.join(ROOT, "web", "index.html");
const tmp = () => fs.mkdtempSync(path.join(os.tmpdir(), "tl-ui-"));

let chromium;
try { ({ chromium } = require("playwright-core")); } catch (e) { /* not installed */ }
const skip = !chromium ? "playwright-core is not installed (run npm install)"
  : !CHROME ? "no Chrome/Chromium found (set CHROME=/path/to/chrome)" : false;

let browser;
test.before(async () => { if (!skip) browser = await chromium.launch({ executablePath: CHROME, args: ["--no-sandbox"] }); });
test.after(async () => { if (browser) await browser.close(); });

// Each test gets a fresh context+page; any page error or console error fails the test.
function ui(name, fn, ctxOpts) {
  test(name, { skip }, async () => {
    const ctx = await browser.newContext({ viewport: { width: 1200, height: 800 }, acceptDownloads: true, ...(ctxOpts || {}) });
    const page = await ctx.newPage();
    const errors = [];
    page.on("pageerror", (e) => errors.push(String(e)));
    page.on("console", (m) => { if (m.type() === "error") errors.push(m.text()); });
    await page.goto(URL);
    try { await fn(page, ctx); } finally { await ctx.close(); }
    assert.deepEqual(errors, []);
  });
}

const loadSample = async (pg) => { await pg.click("#sample"); await pg.waitForSelector("#tl tbody tr"); };
const text = (pg, sel) => pg.innerText(sel);
const count = (pg, sel) => pg.locator(sel).count();
const ev = (pg, expr) => pg.evaluate(expr);
async function eventually(fn, ms = 3000) { const t = Date.now(); for (; ;) { try { return await fn(); } catch (e) { if (Date.now() - t > ms) throw e; await new Promise((r) => setTimeout(r, 50)); } } }

ui("flagged rows show the explanation sentence inline", async (pg) => {
  await loadSample(pg);
  assert.match(await text(pg, "#tl tbody"), /asha\.devops attached the AdministratorAccess managed policy to contractor\.lee/);
});

ui("summary stat cards and activity strip render", async (pg) => {
  await loadSample(pg);
  const stats = await text(pg, "#stats");
  assert.match(stats, /28\s+Events analysed/); assert.match(stats, /17 \(61%\)/); assert.match(stats, /5\s+Distinct actors/);
  assert.ok(await pg.isVisible("#activity-card"));
  assert.ok((await count(pg, "#activity rect")) >= 5);
  assert.match(await pg.getAttribute("#activity", "aria-label"), /Busiest around 2026-11-04/);
});

ui("theme switch changes colours, persists, and tab labels stay readable", async (pg) => {
  const bg = () => ev(pg, "getComputedStyle(document.body).backgroundColor");
  await pg.click("[data-theme-set=dark]"); const dark = await bg();
  await pg.click("[data-theme-set=light]"); const light = await bg();
  assert.notEqual(dark, light); assert.equal(light, "rgb(243, 245, 251)");
  await pg.click("[data-theme-set=dark]");
  await pg.reload();
  assert.equal(await ev(pg, "document.documentElement.dataset.theme"), "dark");
  assert.equal(await pg.getAttribute("[data-theme-set=dark]", "aria-pressed"), "true");
  const [fg, back] = await ev(pg, "(() => { const b = document.querySelector('#tabs button[aria-selected=false]'); return [getComputedStyle(b).color, getComputedStyle(document.body).backgroundColor]; })()");
  assert.notEqual(fg, back);
  await pg.click("[data-theme-set=system]");
  assert.equal(await ev(pg, "document.documentElement.hasAttribute('data-theme')"), false);
});

test("system theme follows the OS setting", { skip }, async () => {
  const ctx = await browser.newContext({ colorScheme: "dark" });
  const pg = await ctx.newPage(); await pg.goto(URL);
  assert.equal(await ev(pg, "getComputedStyle(document.body).backgroundColor"), "rgb(10, 15, 30)");
  await ctx.close();
});

ui("drawer is a real modal: focus stays in, Esc closes, focus returns, scroll lock releases", async (pg) => {
  await loadSample(pg);
  await pg.locator("#tl tbody button.open").nth(3).click();
  assert.equal(await ev(pg, "document.getElementById('drawer').open"), true);
  for (let i = 0; i < 25; i++) {
    await pg.keyboard.press("Tab");
    assert.ok(await ev(pg, "(() => { const a = document.activeElement; return document.getElementById('drawer').contains(a) || a === document.body; })()"));
    assert.ok(await ev(pg, "!document.querySelector('main').contains(document.activeElement)"));
  }
  await pg.keyboard.press("Escape");
  assert.equal(await ev(pg, "document.getElementById('drawer').open"), false);
  assert.ok(await ev(pg, "document.activeElement.classList.contains('open')"));
  await eventually(async () => assert.equal(await ev(pg, "document.body.classList.contains('locked')"), false));
});

ui("drawer: backdrop click closes, previous/next step through events", async (pg) => {
  await loadSample(pg);
  await pg.locator("#tl tbody button.open").first().click();
  assert.equal(await ev(pg, "document.getElementById('d-prev').disabled"), true);
  await pg.click("#d-next");
  assert.equal(await ev(pg, "document.getElementById('d-prev').disabled"), false);
  assert.match(await text(pg, "#d-title"), /AuthorizeSecurityGroupIngress/);
  await pg.mouse.click(10, 400);
  assert.equal(await ev(pg, "document.getElementById('drawer').open"), false);
});

ui("every row lines up, including low severity", async (pg) => {
  await loadSample(pg);
  const xs = await ev(pg, "[...document.querySelectorAll('#tl tbody td.time')].map(td => Math.round(td.getBoundingClientRect().left))");
  assert.equal(new Set(xs).size, 1);
});

ui("a file dropped outside the drop zone is loaded, not opened by the browser", async (pg) => {
  const txt = fs.readFileSync(SAMPLE_PATH, "utf8");
  const prevented = await pg.evaluate((t) => {
    const dt = new DataTransfer(); dt.items.add(new File([t], "dropped.json", { type: "application/json" }));
    const e = new DragEvent("drop", { dataTransfer: dt, bubbles: true, cancelable: true });
    document.querySelector("header").dispatchEvent(e); return e.defaultPrevented;
  }, txt);
  assert.equal(prevented, true);
  await pg.waitForSelector("#tl tbody tr");
  assert.ok(pg.url().startsWith(URL));
});

ui("table header stays pinned while scrolling", async (pg) => {
  const big = [];
  for (let i = 0; i < 40; i++) for (const r of sampleRecords()) big.push({ ...r, eventID: `${i}-${r.eventID}` });
  const f = path.join(tmp(), "big.json"); fs.writeFileSync(f, JSON.stringify({ Records: big }));
  await pg.setInputFiles("#file", f); await pg.waitForSelector("#tl tbody tr");
  await pg.evaluate("window.scrollTo(0, 1800)");
  const top = await ev(pg, "document.querySelector('#tl th').getBoundingClientRect().top");
  assert.ok(Math.abs(top) < 2, `header top was ${top}`);
});

test("mobile layout uses cards with no horizontal scroll", { skip }, async () => {
  const ctx = await browser.newContext({ viewport: { width: 390, height: 800 } });
  const pg = await ctx.newPage(); await pg.goto(URL); await loadSample(pg);
  assert.ok(await ev(pg, "document.documentElement.scrollWidth <= innerWidth"));
  assert.equal(await ev(pg, "getComputedStyle(document.querySelector('#tl thead')).display"), "none");
  assert.ok(await pg.isVisible("#sortsel"));
  await ctx.close();
});

ui("pivots, severity cards and the empty state", async (pg) => {
  await loadSample(pg);
  await pg.locator("#tl tbody button.pivot", { hasText: "root" }).first().click();
  assert.equal(await count(pg, "#active-filters .afilter"), 1);
  assert.deepEqual([...new Set(await pg.locator("#tl tbody td.actor").allInnerTexts())], ["root"]);
  await pg.click("#active-filters .x");
  await pg.click("#chips button[data-sev=critical]");
  assert.equal(await count(pg, "#tl tbody tr"), 2);
  assert.equal(await pg.getAttribute("#chips button[data-sev=critical]", "aria-pressed"), "true");
  await pg.fill("#q", "zzzz-no-match");
  assert.ok(await pg.isVisible("#empty")); assert.match(await text(pg, "#empty"), /No events match/);
  await pg.click("#clear-filters");
  assert.equal(await count(pg, "#tl tbody tr"), 28);
});

ui("sort state is exposed", async (pg) => {
  await loadSample(pg);
  assert.equal(await pg.getAttribute("#tl th[data-sort=time]", "aria-sort"), "ascending");
  await pg.click("#tl th[data-sort=risk] button");
  assert.equal(await pg.getAttribute("#tl th[data-sort=risk]", "aria-sort"), "descending");
  assert.equal(await pg.getAttribute("#tl th[data-sort=time]", "aria-sort"), null);
});

ui("time: UTC label, local toggle, gaps", async (pg) => {
  await loadSample(pg);
  assert.match(await text(pg, "#tznote"), /UTC/);
  assert.ok((await count(pg, "#tl .gap")) > 0);
  await pg.check("#local");
  assert.match(await text(pg, "#tznote"), /local time zone/);
});

ui("tabs follow the keyboard pattern", async (pg) => {
  await pg.focus("#tab-btn-import"); await pg.keyboard.press("ArrowRight");
  assert.equal(await pg.getAttribute("#tab-btn-timeline", "aria-selected"), "true");
  assert.equal(await pg.getAttribute("#tab-btn-import", "tabindex"), "-1");
  assert.equal(await pg.getAttribute("#tab-timeline", "role"), "tabpanel");
});

ui("import: errors are loud, second import dedupes, gzip works, clear resets", async (pg) => {
  const d = tmp(), bad = path.join(d, "bad.json"); fs.writeFileSync(bad, '{"hello":"world"}');
  await pg.setInputFiles("#file", bad);
  await pg.locator("#import-status.error").waitFor();
  assert.equal(await pg.getAttribute("#import-status", "role"), "alert");
  await pg.setInputFiles("#file", SAMPLE_PATH); await pg.waitForSelector("#tl tbody tr");
  await pg.click("#tab-btn-import");
  await pg.setInputFiles("#file", SAMPLE_PATH);
  await pg.locator("#import-status", { hasText: "duplicate" }).waitFor();
  assert.match(await text(pg, "#import-status"), /Total loaded: 28/);
  assert.equal(await count(pg, "#files li"), 3);
  await pg.click("#clear");
  assert.equal(await count(pg, "#files li"), 0);
  const gz = path.join(d, "export.json.gz"); fs.writeFileSync(gz, zlib.gzipSync(fs.readFileSync(SAMPLE_PATH)));
  await pg.setInputFiles("#file", gz); await pg.waitForSelector("#tl tbody tr");
  assert.match(await text(pg, "#stats"), /28\s+Events analysed/);
});

ui("export: preview updates and download works", async (pg) => {
  await loadSample(pg); await pg.click("#tab-btn-export");
  assert.match(await text(pg, "#preview"), /# TrailLens report/);
  await pg.check("input[name=fmt][value=html]");
  assert.match(await text(pg, "#preview"), /<!DOCTYPE html>/);
  const [dl] = await Promise.all([pg.waitForEvent("download"), pg.click("#download")]);
  assert.equal(dl.suggestedFilename(), "traillens-report.html");
});

ui("log content is never executed", async (pg) => {
  const recs = clone(sampleRecords());
  recs[1].userIdentity.userName = "<img src=x onerror=window.__pwned=1>";
  const f = path.join(tmp(), "evil.json"); fs.writeFileSync(f, JSON.stringify({ Records: recs }));
  await pg.setInputFiles("#file", f); await pg.waitForSelector("#tl tbody tr");
  await pg.uncheck("#risky");
  await pg.locator("#tl tbody button.open").nth(1).click();
  assert.equal(await ev(pg, "window.__pwned === 1"), false);
  assert.equal(await count(pg, "#tl img, #drawer img"), 0);
});

// ---------- rules ----------
const ruleIds = (pg) => pg.locator("#rulelist li.rule code").allInnerTexts();

ui("rules are paginated 5 or 10 per page and the choice is remembered", async (pg) => {
  await loadSample(pg); await pg.click("#tab-btn-rules");
  assert.equal(await count(pg, "#rulelist li.rule"), 5);
  assert.match(await text(pg, "#pager-top"), /Page 1 of 4 \(17 rules\)/);
  assert.equal(await pg.isDisabled("#pager-top [data-act=prev]"), true);
  const first = await ruleIds(pg);
  await pg.click("#pager-bottom [data-act=next]");
  assert.match(await text(pg, "#pager-top"), /Page 2 of 4/); assert.notDeepEqual(await ruleIds(pg), first);
  await pg.selectOption("#pager-top select", "10");
  assert.equal(await count(pg, "#rulelist li.rule"), 10); assert.match(await text(pg, "#pager-top"), /Page 1 of 2/);
  await pg.click("#pager-top [data-act=next]");
  assert.equal(await count(pg, "#rulelist li.rule"), 7); assert.equal(await pg.isDisabled("#pager-bottom [data-act=next]"), true);
  await pg.reload(); await pg.click("#tab-btn-rules");
  assert.equal(await count(pg, "#rulelist li.rule"), 10);
});

ui("toggling a rule keeps the page and persists across reloads", async (pg) => {
  await loadSample(pg); await pg.click("#tab-btn-rules");
  await pg.click("#pager-top [data-act=next]");
  const target = (await ruleIds(pg))[0];
  await pg.uncheck(`#rule-${target}`);
  assert.match(await text(pg, "#pager-top"), /Page 2 of 4/); assert.equal((await ruleIds(pg))[0], target);
  await pg.reload(); await pg.click("#sample"); await pg.click("#tab-btn-rules"); await pg.click("#pager-top [data-act=next]");
  assert.equal(await pg.isChecked(`#rule-${target}`), false);
});

ui("rules show what they check and link to matching events", async (pg) => {
  await loadSample(pg); await pg.click("#tab-btn-rules");
  assert.match(await text(pg, "#rulelist li.rule >> nth=0"), /Why it matters/);
  await pg.selectOption("#pager-top select", "10"); await pg.click("#pager-top [data-act=next]");
  await pg.locator("#rulelist li", { hasText: "TL-012" }).getByRole("button", { name: "Show matching events" }).click();
  assert.equal(await count(pg, "#active-filters .afilter"), 1); assert.equal(await count(pg, "#tl tbody tr"), 1);
});

async function fillRule(pg, { name = "Bucket created", events = "CreateBucket", desc = "{actor} created bucket {resource}." } = {}) {
  await pg.click("#addrule summary"); await pg.fill("#rf-name", name); await pg.fill("#rf-desc", desc); await pg.fill("#rf-events", events);
}

ui("rule builder: validation errors are loud", async (pg) => {
  await pg.click("#tab-btn-rules"); await pg.click("#addrule summary"); await pg.click("#rf-save");
  assert.match(await text(pg, "#rf-msg"), /missing 'name'/); assert.equal(await pg.getAttribute("#rf-msg", "role"), "alert");
});

ui("rule builder: preview, save, persist, active in timeline, delete", async (pg) => {
  await loadSample(pg); await pg.click("#tab-btn-rules"); await fillRule(pg);
  await pg.click("#rf-preview");
  assert.match(await text(pg, "#rf-msg"), /Would flag 1 of 28/); assert.match(await text(pg, "#rf-matches"), /created bucket acme-build-artifacts/);
  await pg.click("#rf-save");
  assert.match(await text(pg, "#rf-msg"), /Saved as CUSTOM-001/);
  assert.equal(await pg.locator("#rulelist li.rule", { hasText: "CUSTOM-001" }).count(), 1);
  assert.equal(await count(pg, "#rulelist .tag-custom"), 1);
  await pg.reload(); await pg.click("#sample"); await pg.click("#tab-btn-rules");
  if (!(await pg.locator("#rulelist li.rule", { hasText: "CUSTOM-001" }).count())) await pg.click("#pager-top [data-act=next]");
  assert.equal(await pg.locator("#rulelist li.rule", { hasText: "CUSTOM-001" }).count(), 1);
  await pg.click("#tab-btn-timeline"); await pg.uncheck("#risky");
  assert.match(await text(pg, "#tl tbody"), /created bucket acme-build-artifacts/);
  await pg.click("#tab-btn-rules");
  const li = pg.locator("#rulelist li.rule", { hasText: "CUSTOM-001" });
  await li.getByRole("button", { name: "Delete" }).click();
  await li.getByRole("button", { name: "Click again to delete" }).click();
  assert.equal(await pg.locator("#rulelist li.rule", { hasText: "CUSTOM-001" }).count(), 0);
});

ui("rule builder: conditions, type errors and templates", async (pg) => {
  await loadSample(pg); await pg.click("#tab-btn-rules");
  await fillRule(pg, { name: "Policy on contractor", events: "AttachUserPolicy" });
  await pg.click("#rf-addcond");
  const row = pg.locator("#rf-conds .cond").first();
  await row.locator("input").first().fill("requestParameters.userName"); await row.locator("select").first().selectOption("equals"); await row.locator("input").nth(1).fill("contractor.lee");
  await pg.click("#rf-preview"); assert.match(await text(pg, "#rf-msg"), /Would flag 2 of 28/);
  await row.locator("select").nth(1).selectOption("num"); await pg.click("#rf-preview");
  assert.match(await text(pg, "#rf-msg"), /not a number/);
  await pg.click("#rf-reset");
  await pg.locator("#rulelist li.rule", { hasText: "TL-001" }).getByRole("button", { name: "Use as template" }).click();
  assert.equal(await pg.inputValue("#rf-events"), "AuthorizeSecurityGroupIngress");
});

ui("rule files: download example, import it back, reject bad ones", async (pg) => {
  const d = tmp();
  const grab = async (sel, name) => { const [dl] = await Promise.all([pg.waitForEvent("download"), pg.click(sel)]); const p = path.join(d, name); await dl.saveAs(p); return p; };
  const sampleDl = await grab("#dl-sample", "sample.json");
  assert.equal(JSON.parse(fs.readFileSync(sampleDl, "utf8")).Records.length, 28);
  await pg.click("#sample"); await pg.click("#tab-btn-rules");
  const ex = await grab("#dl-example", "example.yml");
  const doc = yaml.load(fs.readFileSync(ex, "utf8")); assert.equal(doc[0].id, "EXAMPLE-001");
  await pg.setInputFiles("#rule-import", ex);
  await pg.locator("#rule-import-msg", { hasText: "Imported 1 rule" }).waitFor();
  assert.equal(await count(pg, "#dl-custom:not([hidden])"), 1);
  await pg.setInputFiles("#rule-import", ex);   // same id again
  await pg.locator("#rule-import-msg.error", { hasText: "already exists" }).waitFor();
  const bad = path.join(d, "bad.yml"); fs.writeFileSync(bad, "id: B\nname: n\nseverity: spicy\ndescription: d\nevents: [X]\n");
  await pg.setInputFiles("#rule-import", bad);
  await pg.locator("#rule-import-msg.error", { hasText: "severity" }).waitFor();
  const mine = await grab("#dl-custom", "mine.yml");
  const out = yaml.load(fs.readFileSync(mine, "utf8")); assert.equal(out[0].id, "EXAMPLE-001");
  await pg.click("#tab-btn-timeline"); await pg.uncheck("#risky");
  assert.match(await text(pg, "#tl tbody"), /ran CreateBucket on bucket acme-build-artifacts/);
});

ui("'+N more rule' expands to list the other rules and stays open when filtering", async (pg) => {
  await loadSample(pg);
  const btn = pg.locator("#tl tbody .morebtn").first();
  assert.match(await btn.innerText(), /^\+1 more rule$/);
  assert.equal(await btn.getAttribute("aria-expanded"), "false");
  assert.equal(await pg.locator("#tl tbody .more-rules:visible").count(), 0);
  await btn.click();
  assert.equal(await btn.getAttribute("aria-expanded"), "true");
  const list = pg.locator("#tl tbody .more-rules:visible").first();
  assert.match(await list.innerText(), /TL-\d{3}/);
  assert.equal(await ev(pg, "document.getElementById('drawer').open"), false);   // must not open the detail panel
  await pg.fill("#q", "root");            // a re-render keeps it open
  assert.equal(await pg.locator("#tl tbody .morebtn[aria-expanded=true]").count() > 0, true);
  await btn.focus(); await pg.keyboard.press("Enter");
  assert.equal(await btn.getAttribute("aria-expanded"), "false");
});

// ---------- Why TrailLens and Contact ----------
ui("Why TrailLens page is reachable by keyboard and its buttons work", async (pg) => {
  await pg.focus("#tab-btn-import"); await pg.keyboard.press("End");
  assert.equal(await pg.getAttribute("#tab-btn-why", "aria-selected"), "true");
  const body = await text(pg, "#tab-why");
  assert.match(body, /Your data stays in the tab/); assert.match(body, /When it is not the right tool/);
  assert.equal(await pg.getAttribute("#tab-why a.btnlink", "href"), "contact.html");
  await pg.click("#why-sample");
  await pg.waitForSelector("#tl tbody tr"); assert.match(await text(pg, "#stats"), /28\s+Events analysed/);
});

// ---------- direct contact form (Netlify Forms style) ----------
const http = require("http");
const MIME = { ".html": "text/html", ".js": "text/javascript", ".css": "text/css" };
function startSite() {
  const posts = []; const state = { fail: false };
  const server = http.createServer((req, res) => {
    if (req.method === "POST") {   // stands in for Netlify, which stores the submission and serves the action page
      let b = ""; req.on("data", (d) => (b += d));
      return req.on("end", () => {
        if (state.fail) { res.writeHead(500); return res.end(); }
        posts.push({ url: req.url, type: req.headers["content-type"], form: new URLSearchParams(b) }); res.writeHead(303, { Location: "/thanks.html" }); res.end();
      });
    }
    const f = path.join(ROOT, "web", req.url.split("?")[0].replace(/^\/$/, "/index.html"));
    if (!f.startsWith(path.join(ROOT, "web")) || !fs.existsSync(f)) { res.writeHead(404); return res.end(); }
    res.writeHead(200, { "Content-Type": MIME[path.extname(f)] || "application/octet-stream" }); res.end(fs.readFileSync(f));
  });
  return new Promise((r) => server.listen(0, "127.0.0.1", () => r({ server, posts, state, base: `http://127.0.0.1:${server.address().port}` })));
}

test("direct contact form: markup Netlify needs, validation, real submission, security policy", { skip }, async () => {
  const site = await startSite();
  const ctx = await browser.newContext({ viewport: { width: 1000, height: 900 } });
  const pg = await ctx.newPage(); const errors = [];
  pg.on("pageerror", (e) => errors.push(String(e))); pg.on("console", (m) => { if (m.type() === "error") errors.push(m.text()); });
  try {
    await pg.goto(site.base + "/contact.html");
    const f = pg.locator("#contactform");
    assert.equal(await f.getAttribute("data-netlify"), "true"); assert.equal(await f.getAttribute("name"), "contact");
    assert.equal(await f.getAttribute("method"), "POST"); assert.equal(await f.getAttribute("netlify-honeypot"), "bot-field");
    assert.equal(await pg.inputValue("input[name=form-name]"), "contact");
    assert.equal(await ev(pg, "document.querySelector('[name=bot-field]').getBoundingClientRect().right < 0"), true);   // honeypot is off-screen
    assert.match(await pg.getAttribute("meta[http-equiv=Content-Security-Policy]", "content"), /form-action 'self'/);

    await pg.click("#ct-send"); assert.match(await text(pg, "#ct-msg"), /at least 10 characters/); assert.equal(site.posts.length, 0);
    await pg.fill("#ct-message", "Account 493827163550 looks odd."); await pg.click("#ct-send");
    assert.match(await text(pg, "#ct-msg"), /real AWS account ID/); assert.equal(site.posts.length, 0);
    await pg.fill("#ct-message", "Rule idea: flag new access keys created at night."); await pg.fill("#ct-email", "nope"); await pg.click("#ct-send");
    assert.match(await text(pg, "#ct-msg"), /does not look right/); assert.equal(site.posts.length, 0);

    await pg.fill("#ct-email", "sam@example.com"); await pg.fill("#ct-name", "Sam"); await pg.selectOption("#ct-topic", "Rule idea or request");
    await pg.click("#ct-send");
    await pg.locator("#ct-sent").waitFor({ state: "visible" });
    assert.equal(site.posts.length, 1); assert.equal(site.posts[0].url, "/");
    assert.match(site.posts[0].type, /application\/x-www-form-urlencoded/);
    const p = site.posts[0].form;
    assert.equal(p.get("form-name"), "contact"); assert.equal(p.get("topic"), "Rule idea or request"); assert.equal(p.get("name"), "Sam");
    assert.equal(p.get("email"), "sam@example.com"); assert.match(p.get("message"), /new access keys created at night/);
    assert.match(p.get("details"), /^TrailLens 0\.1\.0 \| Mozilla/); assert.equal(p.get("bot-field"), "");
    // the visitor stays on the page: the form is replaced by a confirmation that has focus
    assert.match(pg.url(), /\/contact\.html$/);
    assert.match(await text(pg, "#ct-sent"), /Message sent\./);
    assert.equal(await pg.locator("#contactform").isHidden(), true);
    assert.equal(await ev(pg, "document.activeElement.id"), "ct-sent");
    assert.equal(await pg.getAttribute("#ct-sent", "role"), "status");

    // the analyser page can still send nothing, and links to the direct form when hosted
    await pg.goto(site.base + "/index.html");
    assert.match(await pg.getAttribute("meta[http-equiv=Content-Security-Policy]", "content"), /connect-src 'none'.*form-action 'none'/);
    assert.equal(await pg.getAttribute("a.tablink", "href"), "contact.html");
    assert.equal(await count(pg, "[role=tab]"), 5);   // Contact is a link, not a tab
    assert.deepEqual(errors, []);
  } finally { await ctx.close(); site.server.close(); }
});

test("contact page opened from a folder explains why it cannot send", { skip }, async () => {
  const ctx = await browser.newContext(); const pg = await ctx.newPage();
  await pg.goto("file://" + path.join(ROOT, "web", "contact.html"));
  assert.ok(await pg.isVisible("#ct-offline")); assert.equal(await pg.isDisabled("#ct-send"), true);
  await ctx.close();
});

ui("Contact link in the header goes to the form page", async (pg) => {
  await Promise.all([pg.waitForURL("**/contact.html"), pg.click("a.tablink")]);
  assert.match(await text(pg, "h2"), /Contact/);
});

// ---------- privacy note and reCAPTCHA ----------
test("contact page is set up for Netlify reCAPTCHA without loosening the policy elsewhere", { skip }, async () => {
  const site = await startSite();
  const ctx = await browser.newContext(); const pg = await ctx.newPage();
  const errors = []; pg.on("pageerror", (e) => errors.push(String(e)));
  try {
    await pg.goto(site.base + "/contact.html");
    assert.equal(await pg.locator("#contactform").getAttribute("data-netlify-recaptcha"), "true");
    assert.equal(await count(pg, "#contactform div[data-netlify-recaptcha]"), 1);
    const csp = await pg.getAttribute("meta[http-equiv=Content-Security-Policy]", "content");
    assert.match(csp, /script-src 'self' https:\/\/www\.google\.com\/recaptcha\/ https:\/\/www\.gstatic\.com\/recaptcha\//);
    assert.match(csp, /frame-src https:\/\/www\.google\.com\/recaptcha\//);
    assert.ok(!/unsafe-inline|unsafe-eval/.test(csp), csp);
    assert.match(csp, /connect-src 'self';/);   // background send to this site only, no other host
    for (const page of ["index.html", "privacy.html", "thanks.html"]) {
      await pg.goto(`${site.base}/${page}`);
      const c = await pg.getAttribute("meta[http-equiv=Content-Security-Policy]", "content");
      assert.ok(!/google/.test(c), `${page} must not allow Google`); assert.match(c, /connect-src 'none'/);
    }
    // once Google's widget has loaded it adds this field: an unsolved challenge must not be submitted
    await pg.goto(site.base + "/contact.html");
    await pg.evaluate("(() => { const t = document.createElement('textarea'); t.name = 'g-recaptcha-response'; document.getElementById('contactform').appendChild(t); })()");
    await pg.fill("#ct-message", "A genuine question about rule syntax.");
    await pg.click("#ct-send");
    assert.match(await text(pg, "#ct-msg"), /not a robot/); assert.equal(site.posts.length, 0);
    await pg.evaluate("document.querySelector('[name=g-recaptcha-response]').value = 'token'");
    await pg.click("#ct-send"); await pg.locator("#ct-sent").waitFor({ state: "visible" });
    assert.equal(site.posts.length, 1); assert.equal(site.posts[0].form.get("g-recaptcha-response"), "token");
    assert.deepEqual(errors, []);
  } finally { await ctx.close(); site.server.close(); }
});

test("privacy note exists, matches what the app does, and is linked from every page", { skip }, async () => {
  const site = await startSite();
  const ctx = await browser.newContext(); const pg = await ctx.newPage();
  try {
    await pg.goto(site.base + "/privacy.html");
    const body = await text(pg, "main");
    for (const must of ["90 days", "reCAPTCHA", "local storage", "Netlify"]) assert.ok(body.includes(must), must);
    // the contact address may be shown as text or only as a mailto: link
    const mail = await pg.getAttribute("main a[href^='mailto:']", "href");
    assert.equal(mail, "mailto:rksharma.3195@gmail.com", "privacy page links to the contact email");
    for (const page of ["index.html", "contact.html", "thanks.html"]) {
      await pg.goto(`${site.base}/${page}`);
      assert.equal(await pg.getAttribute("footer a[href='privacy.html']", "href"), "privacy.html", page);
    }
  } finally { await ctx.close(); site.server.close(); }
});

test("every page has a favicon and the policy allows it", { skip }, async () => {
  const site = await startSite();
  const ctx = await browser.newContext(); const pg = await ctx.newPage();
  const problems = [];
  pg.on("console", (m) => { if (/content security policy|refused to/i.test(m.text())) problems.push(m.text()); });
  try {
    for (const page of ["index.html", "contact.html", "privacy.html", "thanks.html"]) {
      await pg.goto(`${site.base}/${page}`);
      const icons = await pg.$$eval("link[rel~='icon']", (ls) => ls.map((l) => l.href.slice(0, 22)));
      assert.ok(icons.length >= 1, `${page} has an icon link`);
      assert.ok(icons.every((h) => h.startsWith("data:")), `${page} icons are inline data: URIs, so the img-src policy stays strict`);
    }
    assert.deepEqual(problems, []);
  } finally { await ctx.close(); site.server.close(); }
});

test("contact: a failed send keeps the message, shows an error, and allows a retry", { skip }, async () => {
  const site = await startSite(); site.state.fail = true;
  const ctx = await browser.newContext(); const pg = await ctx.newPage();
  try {
    await pg.goto(site.base + "/contact.html");
    await pg.fill("#ct-message", "Please keep this text if sending fails."); await pg.click("#ct-send");
    await pg.locator("#ct-msg.error").waitFor();
    assert.match(await text(pg, "#ct-msg"), /could not be sent/);
    assert.equal(await pg.locator("#ct-sent").isHidden(), true);
    assert.equal(await pg.locator("#contactform").isVisible(), true);
    assert.equal(await pg.inputValue("#ct-message"), "Please keep this text if sending fails.");
    assert.equal(await pg.isDisabled("#ct-send"), false); assert.equal(await text(pg, "#ct-send"), "Send message");
    site.state.fail = false; await pg.click("#ct-send");
    await pg.locator("#ct-sent").waitFor({ state: "visible" }); assert.equal(site.posts.length, 1);
  } finally { await ctx.close(); site.server.close(); }
});

test("contact: double-clicking Send posts once, and 'Send another message' gives a clean form", { skip }, async () => {
  const site = await startSite();
  const ctx = await browser.newContext(); const pg = await ctx.newPage();
  try {
    await pg.goto(site.base + "/contact.html");
    await pg.fill("#ct-message", "Only send this one time, please."); await pg.fill("#ct-name", "Sam");
    await pg.dblclick("#ct-send");
    await pg.locator("#ct-sent").waitFor({ state: "visible" });
    assert.equal(site.posts.length, 1);
    await pg.click("#ct-again");
    assert.equal(await pg.locator("#contactform").isVisible(), true); assert.equal(await pg.locator("#ct-sent").isHidden(), true);
    assert.equal(await pg.inputValue("#ct-message"), ""); assert.equal(await pg.inputValue("#ct-name"), "");
    assert.equal(await text(pg, "#ct-count"), "0 / 3000");
    assert.equal(await pg.isDisabled("#ct-send"), false);
    assert.equal(await ev(pg, "document.activeElement.id"), "ct-message");
  } finally { await ctx.close(); site.server.close(); }
});

test("contact: without fetch it falls back to a normal form post and the thanks page", { skip }, async () => {
  const site = await startSite();
  const ctx = await browser.newContext(); const pg = await ctx.newPage();
  await pg.addInitScript("delete window.fetch;");
  try {
    await pg.goto(site.base + "/contact.html");
    await pg.fill("#ct-message", "Old browser without fetch sends this.");
    await Promise.all([pg.waitForURL("**/thanks.html"), pg.click("#ct-send")]);
    assert.equal(site.posts.length, 1); assert.equal(site.posts[0].form.get("form-name"), "contact");
    assert.match(await text(pg, "h2"), /Thanks, your message was sent/);
  } finally { await ctx.close(); site.server.close(); }
});
