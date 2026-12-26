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
  const cands = [
    process.env.CHROME,
    "/usr/bin/google-chrome",
    "/usr/bin/chromium",
    "/usr/bin/chromium-browser",
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
  ].filter(Boolean);
  for (const c of cands) if (fs.existsSync(c)) return c;
  try {
    return (
      execSync("which google-chrome chromium chromium-browser 2>/dev/null", {
        encoding: "utf8",
      }).split("\n")[0] || null
    );
  } catch (e) {
    return null;
  }
}
const CHROME = findChrome();
const URL = "file://" + path.join(ROOT, "web", "index.html");
const tmp = () => fs.mkdtempSync(path.join(os.tmpdir(), "tl-ui-"));

let chromium;
try {
  ({ chromium } = require("playwright-core"));
} catch (e) {
  /* not installed */
}
const skip = !chromium
  ? "playwright-core is not installed (run npm install)"
  : !CHROME
    ? "no Chrome/Chromium found (set CHROME=/path/to/chrome)"
    : false;

let browser;
test.before(async () => {
  if (!skip) browser = await chromium.launch({ executablePath: CHROME, args: ["--no-sandbox"] });
});
test.after(async () => {
  if (browser) await browser.close();
});

// Each test gets a fresh context+page; any page error or console error fails the test.
function ui(name, fn, ctxOpts) {
  test(name, { skip }, async () => {
    const ctx = await browser.newContext({
      viewport: { width: 1200, height: 800 },
      acceptDownloads: true,
      ...(ctxOpts || {}),
    });
    const page = await ctx.newPage();
    const errors = [];
    page.on("pageerror", (e) => errors.push(String(e)));
    page.on("console", (m) => {
      if (m.type() === "error") errors.push(m.text());
    });
    await page.goto(URL);
    try {
      await fn(page, ctx);
    } finally {
      await ctx.close();
    }
    assert.deepEqual(errors, []);
  });
}

const loadSample = async (pg) => {
  await pg.click("#sample");
  await pg.waitForSelector("#tl tbody tr");
};
const text = (pg, sel) => pg.innerText(sel);
const count = (pg, sel) => pg.locator(sel).count();
const ev = (pg, expr) => pg.evaluate(expr);
async function eventually(fn, ms = 3000) {
  const t = Date.now();
  for (;;) {
    try {
      return await fn();
    } catch (e) {
      if (Date.now() - t > ms) throw e;
      await new Promise((r) => setTimeout(r, 50));
    }
  }
}

ui("flagged rows show the explanation sentence inline", async (pg) => {
  await loadSample(pg);
  assert.match(
    await text(pg, "#tl tbody"),
    /asha\.devops attached the AdministratorAccess managed policy to contractor\.lee/,
  );
});

ui("summary line and activity strip render", async (pg) => {
  await loadSample(pg);
  const stats = await text(pg, "#stats");
  assert.match(stats, /28 events analysed/);
  assert.match(stats, /18 \(64%\)/);
  assert.match(stats, /5 actors/);
  assert.ok(await pg.isVisible("#activity-card"));
  assert.ok((await count(pg, "#activity rect")) >= 5);
  assert.match(await pg.getAttribute("#activity", "aria-label"), /Busiest around 2026-11-04/);
  // one named lane per severity, and times along the bottom
  assert.deepEqual(await pg.locator("#lanes span").allInnerTexts(), [
    "Critical",
    "High",
    "Medium",
    "Low",
    "Not flagged",
  ]);
  assert.ok((await count(pg, "#axis span")) >= 3);
  assert.match(await text(pg, "#axis"), /4 Nov/);
});

ui("theme switch changes colours, persists, and tab labels stay readable", async (pg) => {
  const bg = () => ev(pg, "getComputedStyle(document.body).backgroundColor");
  await pg.selectOption("#theme", "dark");
  const dark = await bg();
  await pg.selectOption("#theme", "light");
  const light = await bg();
  assert.notEqual(dark, light);
  assert.equal(light, "rgb(246, 248, 251)");
  await pg.selectOption("#theme", "dark");
  await pg.reload();
  assert.equal(await ev(pg, "document.documentElement.dataset.theme"), "dark");
  assert.equal(await pg.inputValue("#theme"), "dark");
  const [fg, back] = await ev(
    pg,
    "(() => { const b = document.querySelector('#tabs button[aria-selected=false]'); return [getComputedStyle(b).color, getComputedStyle(document.body).backgroundColor]; })()",
  );
  assert.notEqual(fg, back);
  await pg.selectOption("#theme", "system");
  assert.equal(await ev(pg, "document.documentElement.hasAttribute('data-theme')"), false);
});

test("system theme follows the OS setting", { skip }, async () => {
  const ctx = await browser.newContext({ colorScheme: "dark" });
  const pg = await ctx.newPage();
  await pg.goto(URL);
  assert.equal(await ev(pg, "getComputedStyle(document.body).backgroundColor"), "rgb(19, 24, 32)");
  await ctx.close();
});

ui(
  "drawer is a real modal: focus stays in, Esc closes, focus returns, scroll lock releases",
  async (pg) => {
    await loadSample(pg);
    await pg.locator("#tl tbody button.open").nth(3).click();
    assert.equal(await ev(pg, "document.getElementById('drawer').open"), true);
    for (let i = 0; i < 25; i++) {
      await pg.keyboard.press("Tab");
      assert.ok(
        await ev(
          pg,
          "(() => { const a = document.activeElement; return document.getElementById('drawer').contains(a) || a === document.body; })()",
        ),
      );
      assert.ok(await ev(pg, "!document.querySelector('main').contains(document.activeElement)"));
    }
    await pg.keyboard.press("Escape");
    assert.equal(await ev(pg, "document.getElementById('drawer').open"), false);
    assert.ok(await ev(pg, "document.activeElement.classList.contains('open')"));
    await eventually(async () =>
      assert.equal(await ev(pg, "document.body.classList.contains('locked')"), false),
    );
  },
);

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
  const xs = await ev(
    pg,
    "[...document.querySelectorAll('#tl tbody td.time')].map(td => Math.round(td.getBoundingClientRect().left))",
  );
  assert.equal(new Set(xs).size, 1);
});

ui("a file dropped outside the drop zone is loaded, not opened by the browser", async (pg) => {
  const txt = fs.readFileSync(SAMPLE_PATH, "utf8");
  const prevented = await pg.evaluate((t) => {
    const dt = new DataTransfer();
    dt.items.add(new File([t], "dropped.json", { type: "application/json" }));
    const e = new DragEvent("drop", { dataTransfer: dt, bubbles: true, cancelable: true });
    document.querySelector("header").dispatchEvent(e);
    return e.defaultPrevented;
  }, txt);
  assert.equal(prevented, true);
  await pg.waitForSelector("#tl tbody tr");
  assert.ok(pg.url().startsWith(URL));
});

ui("table header stays pinned while scrolling", async (pg) => {
  const big = [];
  for (let i = 0; i < 40; i++)
    for (const r of sampleRecords()) big.push({ ...r, eventID: `${i}-${r.eventID}` });
  const f = path.join(tmp(), "big.json");
  fs.writeFileSync(f, JSON.stringify({ Records: big }));
  await pg.setInputFiles("#file", f);
  await pg.waitForSelector("#tl tbody tr");
  await pg.evaluate("window.scrollTo(0, 1800)");
  const top = await ev(pg, "document.querySelector('#tl th').getBoundingClientRect().top");
  assert.ok(Math.abs(top) < 2, `header top was ${top}`);
});

test("mobile layout uses cards with no horizontal scroll", { skip }, async () => {
  const ctx = await browser.newContext({ viewport: { width: 390, height: 800 } });
  const pg = await ctx.newPage();
  await pg.goto(URL);
  await loadSample(pg);
  assert.ok(await ev(pg, "document.documentElement.scrollWidth <= innerWidth"));
  assert.equal(
    await ev(pg, "getComputedStyle(document.querySelector('#tl thead')).display"),
    "none",
  );
  assert.equal(await pg.isVisible("#sortsel"), false);
  await pg.click("#filters-btn");
  assert.ok(await pg.isVisible("#sortsel"));
  // the header stays small: the tabs scroll sideways instead of wrapping
  assert.ok((await ev(pg, "document.querySelector('header').offsetHeight")) <= 100);
  // the two-column pages become one column
  await pg.locator("#tl td.actor button").first().click();
  const columns = (sel) =>
    ev(
      pg,
      `getComputedStyle(document.querySelector("${sel}")).gridTemplateColumns.split(" ").length`,
    );
  assert.equal(await columns(".actor-grid"), 1);
  await pg.click("#tab-btn-export");
  assert.equal(await columns(".export"), 1);
  await ctx.close();
});

ui("pivots, severity cards and the empty state", async (pg) => {
  await loadSample(pg);
  await pg.locator("#tl tbody button.pivot", { hasText: "192.0.2.99" }).first().click();
  assert.equal(await count(pg, "#active-filters .afilter"), 1);
  await pg.click("#active-filters .x");
  // a name opens that identity's page, and the page can hand its events back to the Timeline
  await pg.locator("#tl tbody td.actor button", { hasText: "root" }).first().click();
  assert.equal(await text(pg, "#actor-body h2"), "root");
  await pg.getByRole("button", { name: /on the Timeline/ }).click();
  assert.equal(await count(pg, "#active-filters .afilter"), 1);
  assert.deepEqual([...new Set(await pg.locator("#tl tbody td.actor").allInnerTexts())], ["root"]);
  await pg.click("#active-filters .x");
  await pg.click("#chips button[data-sev=critical]");
  assert.equal(await count(pg, "#tl tbody tr"), 3);
  assert.equal(await pg.getAttribute("#chips button[data-sev=critical]", "aria-pressed"), "true");
  await pg.fill("#q", "zzzz-no-match");
  assert.ok(await pg.isVisible("#empty"));
  assert.match(await text(pg, "#empty"), /No events match/);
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
  await pg.focus("#tab-btn-import");
  await pg.keyboard.press("ArrowRight");
  assert.equal(await pg.getAttribute("#tab-btn-timeline", "aria-selected"), "true");
  assert.equal(await pg.getAttribute("#tab-btn-import", "tabindex"), "-1");
  assert.equal(await pg.getAttribute("#tab-timeline", "role"), "tabpanel");
});

ui("import: errors are loud, second import dedupes, gzip works, clear resets", async (pg) => {
  const d = tmp(),
    bad = path.join(d, "bad.json");
  fs.writeFileSync(bad, '{"hello":"world"}');
  await pg.setInputFiles("#file", bad);
  await pg.locator("#import-status.error").waitFor();
  assert.equal(await pg.getAttribute("#import-status", "role"), "alert");
  await pg.setInputFiles("#file", SAMPLE_PATH);
  await pg.waitForSelector("#tl tbody tr");
  await pg.click("#tab-btn-import");
  await pg.setInputFiles("#file", SAMPLE_PATH);
  await pg.locator("#import-status", { hasText: "duplicate" }).waitFor();
  assert.match(await text(pg, "#import-status"), /Total loaded: 28/);
  assert.equal(await count(pg, "#files li"), 3);
  await pg.click("#clear");
  assert.equal(await count(pg, "#files li"), 0);
  const gz = path.join(d, "export.json.gz");
  fs.writeFileSync(gz, zlib.gzipSync(fs.readFileSync(SAMPLE_PATH)));
  await pg.setInputFiles("#file", gz);
  await pg.waitForSelector("#tl tbody tr");
  assert.match(await text(pg, "#stats"), /28 events analysed/);
});

ui("export: preview updates and download works", async (pg) => {
  await loadSample(pg);
  await pg.click("#tab-btn-export");
  // pressed at once, before the checklist reaches the preview: the file must have it anyway
  const [early] = await Promise.all([pg.waitForEvent("download"), pg.click("#download")]);
  assert.match(fs.readFileSync(await early.path(), "utf8"), /What to do/);
  await eventually(async () => assert.match(await text(pg, "#preview-doc"), /What to do/));
  const doc = await text(pg, "#preview-doc");
  assert.match(doc, /Likely account takeover by root/);
  assert.doesNotMatch(doc, /192\.0\.2\.99|aws iam/); // redacted unless asked otherwise
  await pg.uncheck("#exp-redact");
  await eventually(async () => assert.match(await text(pg, "#preview-doc"), /start-logging/));
  await pg.check("input[name=fmt][value=md]");
  assert.match(await text(pg, "#preview"), /# TrailLens report/);
  await pg.check("input[name=fmt][value=html]");
  const [dl] = await Promise.all([pg.waitForEvent("download"), pg.click("#download")]);
  assert.equal(dl.suggestedFilename(), "traillens-report.html");
});

ui("log content is never executed", async (pg) => {
  const recs = clone(sampleRecords());
  recs[1].userIdentity.userName = "<img src=x onerror=window.__pwned=1>";
  const f = path.join(tmp(), "evil.json");
  fs.writeFileSync(f, JSON.stringify({ Records: recs }));
  await pg.setInputFiles("#file", f);
  await pg.waitForSelector("#tl tbody tr");
  await pg.uncheck("#risky");
  await pg.locator("#tl tbody button.open").nth(1).click();
  assert.equal(await ev(pg, "window.__pwned === 1"), false);
  assert.equal(await count(pg, "#tl img, #drawer img"), 0);
});

// ---------- rules ----------
const ruleIds = (pg) => pg.locator("#rulelist li.rule code").allInnerTexts();

ui("rules are grouped, and groups open one by one or all together", async (pg) => {
  await loadSample(pg);
  await pg.click("#tab-btn-rules");
  assert.equal(await text(pg, "#rules-count"), "63 rules");
  assert.equal(await count(pg, "#rulelist li.rule"), 63);
  assert.equal(await count(pg, "#rulelist li.rule:visible"), 0);
  await pg.locator("#rulelist summary", { hasText: "S3 buckets" }).click();
  assert.equal(await count(pg, "#rulelist li.rule:visible"), 4);
  await pg.click("#expand-all");
  assert.equal(await count(pg, "#rulelist li.rule:visible"), 63);
  assert.equal(await text(pg, "#expand-all"), "Close all groups");
  await pg.click("#expand-all");
  assert.equal(await count(pg, "#rulelist li.rule:visible"), 0);
});

ui("rules can be searched and filtered by severity", async (pg) => {
  await pg.click("#tab-btn-rules");
  await pg.fill("#find-rule", "stoplogging");
  assert.deepEqual(await ruleIds(pg), ["TL-012", "TL-032"]);
  await pg.selectOption("#find-sev", "critical");
  assert.deepEqual(await ruleIds(pg), ["TL-012"]);
  assert.equal(await text(pg, "#rules-count"), "1 of 63 rules");
  await pg.fill("#find-rule", "zzzz");
  assert.match(await text(pg, "#rulelist"), /No rule matches/);
  await pg.fill("#find-rule", "");
  await pg.selectOption("#find-sev", "");
  assert.equal(await count(pg, "#rulelist li.rule:visible"), 0); // back to how the groups were
});

ui("toggling a rule keeps its group open and persists across reloads", async (pg) => {
  await loadSample(pg);
  await pg.click("#tab-btn-rules");
  await pg.locator("#rulelist summary", { hasText: "S3 buckets" }).click();
  await pg.uncheck("#rule-TL-016");
  assert.ok(await pg.isVisible("#rule-TL-016"));
  assert.equal(await ev(pg, "document.activeElement.id"), "rule-TL-016");
  await pg.reload();
  await pg.click("#sample");
  await pg.click("#tab-btn-rules");
  assert.equal(await pg.isChecked("#rule-TL-016"), false);
});

ui("rules say why they matter, what they check, and link to matching events", async (pg) => {
  await loadSample(pg);
  await pg.click("#tab-btn-rules");
  await pg.fill("#find-rule", "TL-012");
  const li = pg.locator("#rulelist li.rule").first();
  assert.match(await li.innerText(), /later changes leave no record/);
  assert.doesNotMatch(await text(pg, "#rulelist"), /<actor>|\{actor\}/);
  await li.locator("summary").click();
  assert.match(await li.innerText(), /On the Timeline:.*actor/);
  await li.getByRole("button", { name: "Show 1 match" }).click();
  assert.equal(await count(pg, "#active-filters .afilter"), 1);
  assert.equal(await count(pg, "#tl tbody tr"), 1);
});

ui("takeover banner: names who, when and how many steps, and shows only those", async (pg) => {
  await loadSample(pg);
  const box = await text(pg, "#alarm");
  assert.match(box, /Likely account takeover by root/);
  assert.match(box, /4 Nov 2026, 02:14 to 02:20 UTC, 4 steps from 192\.0\.2\.99/);
  await pg.click("#alarm .show");
  assert.equal(await count(pg, "#tl tbody tr"), 4);
  assert.equal(await text(pg, "#alarm .show"), "Show all events");
  await pg.click("#alarm .show");
  assert.equal(await count(pg, "#tl tbody tr"), 18);
  // no banner when the rule is off
  await pg.click("#tab-btn-rules");
  await pg.fill("#find-rule", "TL-036");
  await pg.uncheck("#rule-TL-036");
  await pg.click("#tab-btn-timeline");
  assert.equal(await pg.isVisible("#alarm"), false);
});

ui("several takeovers share one panel, with a row and a button each", async (pg) => {
  await pg.setInputFiles("#file", path.join(ROOT, "samples", "synthetic-large.zip"));
  await pg.waitForSelector("#tl tbody tr", { timeout: 60000 });
  assert.equal(await text(pg, "#alarm .count"), "2 likely account takeovers");
  assert.equal(await count(pg, "#alarm .alarm"), 2);
  assert.match(await text(pg, "#alarm .alarm >> nth=1"), /asha\.devops\s*18 Dec 2026/);
  // the first path is open, the second opens on request; a long one is cut to its key steps
  assert.equal(await count(pg, "#alarm .path:visible"), 1);
  await pg.locator("#alarm .toggle").nth(1).click();
  assert.equal(await count(pg, "#alarm .path:visible"), 2);
  assert.ok((await pg.locator("#alarm .path").nth(1).locator(".node").count()) <= 6);
  assert.match(
    await pg.locator("#alarm .path").nth(1).innerText(),
    /Read a secret[\s\S]*not drawn/,
  );
  await pg.locator("#alarm .show").nth(1).click();
  assert.equal(await count(pg, "#tl tbody tr"), 13);
});

ui("attack path: names each step, the time between them, and opens the event", async (pg) => {
  await loadSample(pg);
  assert.deepEqual(await pg.locator("#alarm .path strong").allInnerTexts(), [
    "Signed in without MFA",
    "Removed MFA",
    "Stopped logging",
    "Added admin policy",
  ]);
  assert.deepEqual(await pg.locator("#alarm .path .gap").allInnerTexts(), [
    "+2m 22s",
    "+2m 19s",
    "+1m 22s",
  ]);
  await pg.locator("#alarm .node", { hasText: "Stopped logging" }).click();
  assert.equal(await text(pg, "#d-title"), "StopLogging");
  assert.equal(await count(pg, "#tl tbody tr"), 4);
});

ui("import screen: a real example first, a summary once something is loaded", async (pg) => {
  await pg.locator("#example .path").waitFor();
  assert.match(await text(pg, "#example"), /Likely account takeover by root/);
  assert.equal(await count(pg, "#example .example-rows li"), 3);
  await loadSample(pg);
  await pg.click("#tab-btn-import");
  assert.equal(await pg.isVisible("#example"), false);
  assert.equal(await text(pg, "#loaded-title"), "28 events loaded");
  await pg.click("#view-flagged");
  assert.equal(await count(pg, "#tl tbody tr"), 18);
  await pg.click("#tab-btn-import");
  await pg.click("#clear");
  assert.ok(await pg.isVisible("#example"));
});

ui("keyboard: / searches, J and K move, and the shortcuts can be turned off", async (pg) => {
  const row = () => ev(pg, "document.activeElement.closest('tr')?.dataset.i");
  await loadSample(pg);
  await pg.keyboard.press("j");
  assert.equal(await row(), "0");
  await pg.keyboard.press("j");
  await pg.keyboard.press("j");
  await pg.keyboard.press("k");
  assert.equal(await row(), "1");
  await pg.keyboard.press("Enter");
  assert.match(await text(pg, "#d-title"), /AuthorizeSecurityGroupIngress/);
  await pg.keyboard.press("j"); // also steps through the open panel
  assert.equal(await text(pg, "#d-title"), "CreateUser");
  await pg.keyboard.press("Escape");
  await pg.keyboard.press("/");
  await pg.keyboard.type("jk/");
  assert.equal(await pg.inputValue("#q"), "jk/"); // typing is typing
  await pg.fill("#q", "");
  await pg.click("#keys-toggle");
  await pg.reload();
  await loadSample(pg);
  await pg.keyboard.press("j");
  assert.equal(await row(), undefined);
});

ui("what to do: a checklist with commands to copy, worked out from the records", async (pg) => {
  await loadSample(pg);
  await pg.click(".todo summary");
  await pg.waitForSelector(".todo ol");
  const all = (await pg.locator(".todo code").allInnerTexts()).join("\n");
  assert.match(all, /aws cloudtrail start-logging --name org-trail --region us-east-1/);
  assert.match(all, /aws iam delete-user-policy --user-name contractor\.lee/);
  await pg.locator(".todo input").first().check();
  await pg.fill("#q", "root"); // redrawing keeps it open and ticked
  assert.ok(await pg.locator(".todo input").first().isChecked());
});

ui("detail panel leads with the sentence, the reason and the next step", async (pg) => {
  await loadSample(pg);
  await pg.locator("#tl button.open", { hasText: "AdministratorAccess" }).click();
  await pg.waitForSelector("#d-todo .cmd");
  const body = await text(pg, "#d-body");
  const at = (t) => body.indexOf(t);
  assert.ok(at("granting full account control") < at("can now do anything in the account"));
  assert.ok(at("can now do anything") < at("detach-user-policy"));
  assert.ok(at("detach-user-policy") < at("All fields"));
  assert.equal(await pg.isVisible("#d-body dl"), false);
});

ui("identity page: networks, keys, and what they made", async (pg) => {
  await pg.setInputFiles("#file", path.join(ROOT, "samples", "synthetic-large.zip"));
  await pg.waitForSelector("#tl tbody tr", { timeout: 60000 });
  await pg.locator("#tl td.actor button", { hasText: "asha.devops" }).first().click();
  const page = await text(pg, "#actor-body");
  assert.match(page, /IAM user\. 3,031 events, 20 flagged/);
  assert.match(page, /192\.0\.2\.99\s*new for them/);
  assert.match(page, /AKIA\w+EXAMPLE\s+Long-lived/);
  assert.match(page, /User svc-backup-2/);
  await pg.click("#actor-back");
  assert.ok(await pg.isVisible("#tl"));
  await pg.fill("#q", "AKIA00000000XEXAMPLE"); // a key can be traced from the search box
  await eventually(async () => assert.ok((await count(pg, "#tl tbody tr")) >= 20));
});

ui(
  "chart: follows the filters, and dragging or typing a time range filters the table",
  async (pg) => {
    await loadSample(pg);
    const marks = await count(pg, "#activity .mark");
    await pg.fill("#q", "ravi");
    assert.ok((await count(pg, "#activity .mark")) < marks);
    await pg.fill("#q", "");
    const box = await pg.locator("#activity").boundingBox();
    await pg.mouse.move(box.x + box.width * 0.65, box.y + 20);
    await pg.mouse.down();
    await pg.mouse.move(box.x + box.width * 0.75, box.y + 20, { steps: 4 });
    await pg.mouse.up();
    const some = await count(pg, "#tl tbody tr");
    assert.ok(some > 0 && some < 18, String(some));
    assert.match(await text(pg, "#active-filters"), /Time: 4 Nov 2026/);
    await pg.click("#active-filters .x");
    assert.equal(await count(pg, "#tl tbody tr"), 18);
    await pg.click("#time-btn");
    await pg.fill("#time-from", "2026-11-04T02:14:00");
    await pg.fill("#time-to", "2026-11-04T02:20:12");
    await pg.keyboard.press("Enter");
    assert.equal(await count(pg, "#tl tbody tr"), 4);
  },
);

ui("'Not flagged' works while only risky events are shown", async (pg) => {
  await loadSample(pg);
  await pg.click("#chips button[data-sev=none]");
  assert.equal(await count(pg, "#tl tbody tr"), 10);
});

async function fillRule(
  pg,
  {
    name = "Bucket created",
    events = "CreateBucket",
    desc = "{actor} created bucket {resource}.",
  } = {},
) {
  await pg.click("#addrule summary");
  await pg.fill("#rf-name", name);
  await pg.fill("#rf-desc", desc);
  await pg.fill("#rf-events", events);
}

ui("rule builder: validation errors are loud", async (pg) => {
  await pg.click("#tab-btn-rules");
  await pg.click("#addrule summary");
  await pg.click("#rf-save");
  assert.match(await text(pg, "#rf-msg"), /missing 'name'/);
  assert.equal(await pg.getAttribute("#rf-msg", "role"), "alert");
});

ui("rule builder: preview, save, persist, active in timeline, delete", async (pg) => {
  await loadSample(pg);
  await pg.click("#tab-btn-rules");
  await fillRule(pg);
  await pg.click("#rf-preview");
  await pg.locator("#rf-msg", { hasText: "Would flag 1 of 28" }).waitFor();
  assert.match(await text(pg, "#rf-matches"), /created bucket acme-build-artifacts/);
  await pg.click("#rf-save");
  assert.match(await text(pg, "#rf-msg"), /Saved as CUSTOM-001/);
  assert.equal(await pg.locator("#rulelist li.rule", { hasText: "CUSTOM-001" }).count(), 1);
  assert.match(await text(pg, "#rulelist details.group >> nth=0"), /Your own rules\s*1 rule/);
  await pg.reload();
  await pg.click("#sample");
  await pg.click("#tab-btn-rules");

  assert.equal(await pg.locator("#rulelist li.rule", { hasText: "CUSTOM-001" }).count(), 1);
  await pg.click("#tab-btn-timeline");
  await pg.uncheck("#risky");
  await eventually(async () =>
    assert.match(await text(pg, "#tl tbody"), /created bucket acme-build-artifacts/),
  );
  await pg.click("#tab-btn-rules");
  const li = pg.locator("#rulelist li.rule", { hasText: "CUSTOM-001" });
  await li.getByRole("button", { name: "Delete" }).click();
  await li.getByRole("button", { name: "Click again to delete" }).click();
  assert.equal(await pg.locator("#rulelist li.rule", { hasText: "CUSTOM-001" }).count(), 0);
});

ui("rule builder: conditions, type errors and templates", async (pg) => {
  await loadSample(pg);
  await pg.click("#tab-btn-rules");
  await fillRule(pg, { name: "Policy on contractor", events: "AttachUserPolicy" });
  await pg.click("#rf-addcond");
  const row = pg.locator("#rf-conds .cond").first();
  await row.locator("input").first().fill("requestParameters.userName");
  await row.locator("select").first().selectOption("equals");
  await row.locator("input").nth(1).fill("contractor.lee");
  await pg.click("#rf-preview");
  await pg.locator("#rf-msg", { hasText: "Would flag 2 of 28" }).waitFor();
  await row.locator("select").nth(1).selectOption("num");
  await pg.click("#rf-preview");
  assert.match(await text(pg, "#rf-msg"), /not a number/);
  await pg.click("#rf-reset");
  await pg.fill("#find-rule", "TL-001");
  await pg.locator("#rulelist li.rule summary").click();
  await pg
    .locator("#rulelist li.rule", { hasText: "TL-001" })
    .getByRole("button", { name: "Use as template" })
    .click();
  assert.equal(await pg.inputValue("#rf-events"), "AuthorizeSecurityGroupIngress");
});

ui("rule files: download example, import it back, reject bad ones", async (pg) => {
  const d = tmp();
  const grab = async (sel, name) => {
    const [dl] = await Promise.all([pg.waitForEvent("download"), pg.click(sel)]);
    const p = path.join(d, name);
    await dl.saveAs(p);
    return p;
  };
  const sampleDl = await grab("#dl-sample", "sample.json");
  assert.equal(JSON.parse(fs.readFileSync(sampleDl, "utf8")).Records.length, 28);
  await pg.click("#sample");
  await pg.click("#tab-btn-rules");
  const ex = await grab("#dl-example", "example.yml");
  const doc = yaml.load(fs.readFileSync(ex, "utf8"));
  assert.equal(doc[0].id, "EXAMPLE-001");
  await pg.setInputFiles("#rule-import", ex);
  await pg.locator("#rule-import-msg", { hasText: "Imported 1 rule" }).waitFor();
  assert.equal(await count(pg, "#dl-custom:not([hidden])"), 1);
  await pg.setInputFiles("#rule-import", ex); // same id again
  await pg.locator("#rule-import-msg.error", { hasText: "already exists" }).waitFor();
  const bad = path.join(d, "bad.yml");
  fs.writeFileSync(bad, "id: B\nname: n\nseverity: spicy\ndescription: d\nevents: [X]\n");
  await pg.setInputFiles("#rule-import", bad);
  await pg.locator("#rule-import-msg.error", { hasText: "severity" }).waitFor();
  const mine = await grab("#dl-custom", "mine.yml");
  const out = yaml.load(fs.readFileSync(mine, "utf8"));
  assert.equal(out[0].id, "EXAMPLE-001");
  await pg.click("#tab-btn-timeline");
  await pg.uncheck("#risky");
  await eventually(async () =>
    assert.match(await text(pg, "#tl tbody"), /ran CreateBucket on bucket acme-build-artifacts/),
  );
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
  assert.equal(await ev(pg, "document.getElementById('drawer').open"), false); // must not open the detail panel
  await pg.fill("#q", "root"); // a re-render keeps it open
  assert.equal((await pg.locator("#tl tbody .morebtn[aria-expanded=true]").count()) > 0, true);
  await btn.focus();
  await pg.keyboard.press("Enter");
  assert.equal(await btn.getAttribute("aria-expanded"), "false");
});

// ---------- Why TrailLens and Contact ----------
ui("Why TrailLens page is reachable by keyboard and its buttons work", async (pg) => {
  await pg.focus("#tab-btn-import");
  await pg.keyboard.press("End");
  assert.equal(await pg.getAttribute("#tab-btn-why", "aria-selected"), "true");
  const body = await text(pg, "#tab-why");
  assert.match(body, /Your data stays in the tab/);
  assert.match(body, /Why not a script, Athena or GuardDuty\?/);
  assert.match(body, /When it is not the right tool/);
  assert.equal(await pg.getAttribute("#tab-why a.btnlink", "href"), "contact.html");
  await pg.click("#why-sample");
  await pg.waitForSelector("#tl tbody tr");
  assert.match(await text(pg, "#stats"), /28 events analysed/);
});

// ---------- direct contact form (Netlify Forms style) ----------
const http = require("http");
const { headersFor } = require("../testlib/netlify-headers");
const MIME = { ".html": "text/html", ".js": "text/javascript", ".css": "text/css" };
function startSite({ plain = false } = {}) {
  // plain: a host that sends no security headers
  const posts = [];
  const state = { fail: false };
  const server = http.createServer((req, res) => {
    if (req.method === "POST") {
      // stands in for Netlify, which stores the submission and serves the action page
      let b = "";
      req.on("data", (d) => (b += d));
      return req.on("end", () => {
        if (state.fail) {
          res.writeHead(500);
          return res.end();
        }
        posts.push({
          url: req.url,
          type: req.headers["content-type"],
          form: new URLSearchParams(b),
        });
        res.writeHead(303, { Location: "/thanks.html" });
        res.end();
      });
    }
    const f = path.join(ROOT, "web", req.url.split("?")[0].replace(/^\/$/, "/index.html"));
    if (!f.startsWith(path.join(ROOT, "web")) || !fs.existsSync(f)) {
      res.writeHead(404);
      return res.end();
    }
    res.writeHead(200, {
      ...(plain ? {} : headersFor(req.url)),
      "Content-Type": MIME[path.extname(f)] || "application/octet-stream",
    });
    res.end(fs.readFileSync(f));
  });
  return new Promise((r) =>
    server.listen(0, "127.0.0.1", () =>
      r({ server, posts, state, base: `http://127.0.0.1:${server.address().port}` }),
    ),
  );
}

test(
  "direct contact form: markup Netlify needs, validation, real submission, security policy",
  { skip },
  async () => {
    const site = await startSite();
    const ctx = await browser.newContext({ viewport: { width: 1000, height: 900 } });
    const pg = await ctx.newPage();
    const errors = [];
    pg.on("pageerror", (e) => errors.push(String(e)));
    pg.on("console", (m) => {
      if (m.type() === "error") errors.push(m.text());
    });
    try {
      await pg.goto(site.base + "/contact.html");
      const f = pg.locator("#contactform");
      assert.equal(await f.getAttribute("data-netlify"), "true");
      assert.equal(await f.getAttribute("name"), "contact");
      assert.equal(await f.getAttribute("method"), "POST");
      assert.equal(await f.getAttribute("netlify-honeypot"), "bot-field");
      assert.equal(await pg.inputValue("input[name=form-name]"), "contact");
      assert.equal(
        await ev(
          pg,
          "document.querySelector('[name=bot-field]').getBoundingClientRect().right < 0",
        ),
        true,
      ); // honeypot is off-screen
      assert.match(
        await pg.getAttribute("meta[http-equiv=Content-Security-Policy]", "content"),
        /form-action 'self'/,
      );

      await pg.click("#ct-send");
      assert.match(await text(pg, "#ct-msg"), /at least 10 characters/);
      assert.equal(site.posts.length, 0);
      await pg.fill("#ct-message", "Account 493827163550 looks odd.");
      await pg.click("#ct-send");
      assert.match(await text(pg, "#ct-msg"), /real AWS account ID/);
      assert.equal(site.posts.length, 0);
      await pg.fill("#ct-message", "Rule idea: flag new access keys created at night.");
      await pg.fill("#ct-email", "nope");
      await pg.click("#ct-send");
      assert.match(await text(pg, "#ct-msg"), /does not look right/);
      assert.equal(site.posts.length, 0);

      await pg.fill("#ct-email", "sam@example.com");
      await pg.fill("#ct-name", "Sam");
      await pg.selectOption("#ct-topic", "Rule idea or request");
      await pg.click("#ct-send");
      await pg.locator("#ct-sent").waitFor({ state: "visible" });
      assert.equal(site.posts.length, 1);
      assert.equal(site.posts[0].url, "/");
      assert.match(site.posts[0].type, /application\/x-www-form-urlencoded/);
      const p = site.posts[0].form;
      assert.equal(p.get("form-name"), "contact");
      assert.equal(p.get("topic"), "Rule idea or request");
      assert.equal(p.get("name"), "Sam");
      assert.equal(p.get("email"), "sam@example.com");
      assert.match(p.get("message"), /new access keys created at night/);
      const { version } = require("../package.json");
      assert.ok(p.get("details").startsWith(`TrailLens ${version} | Mozilla`));
      assert.equal(p.get("bot-field"), "");
      // the visitor stays on the page: the form is replaced by a confirmation that has focus
      assert.match(pg.url(), /\/contact\.html$/);
      assert.match(await text(pg, "#ct-sent"), /Message sent\./);
      assert.equal(await pg.locator("#contactform").isHidden(), true);
      assert.equal(await ev(pg, "document.activeElement.id"), "ct-sent");
      assert.equal(await pg.getAttribute("#ct-sent", "role"), "status");

      // the analyser page can still send nothing, and links to the direct form when hosted
      await pg.goto(site.base + "/index.html");
      assert.match(
        await pg.getAttribute("meta[http-equiv=Content-Security-Policy]", "content"),
        /connect-src 'none'.*form-action 'none'/,
      );
      assert.equal(await pg.getAttribute("a.tablink", "href"), "contact.html");
      assert.equal(await count(pg, "[role=tab]"), 5); // Contact is a link, not a tab
      assert.deepEqual(errors, []);
    } finally {
      await ctx.close();
      site.server.close();
    }
  },
);

test("contact page opened from a folder explains why it cannot send", { skip }, async () => {
  const ctx = await browser.newContext();
  const pg = await ctx.newPage();
  await pg.goto("file://" + path.join(ROOT, "web", "contact.html"));
  assert.ok(await pg.isVisible("#ct-offline"));
  assert.equal(await pg.isDisabled("#ct-send"), true);
  await ctx.close();
});

ui("Contact link in the header goes to the form page", async (pg) => {
  await Promise.all([pg.waitForURL("**/contact.html"), pg.click("a.tablink")]);
  assert.match(await text(pg, "h2"), /Contact/);
});

// ---------- privacy note and reCAPTCHA ----------
test(
  "contact page is set up for Netlify reCAPTCHA without loosening the policy elsewhere",
  { skip },
  async () => {
    const site = await startSite();
    const ctx = await browser.newContext();
    const pg = await ctx.newPage();
    const errors = [];
    pg.on("pageerror", (e) => errors.push(String(e)));
    try {
      await pg.goto(site.base + "/contact.html");
      assert.equal(await pg.locator("#contactform").getAttribute("data-netlify-recaptcha"), "true");
      assert.equal(await count(pg, "#contactform div[data-netlify-recaptcha]"), 1);
      const csp = await pg.getAttribute("meta[http-equiv=Content-Security-Policy]", "content");
      assert.match(
        csp,
        /script-src 'self' https:\/\/www\.google\.com\/recaptcha\/ https:\/\/www\.gstatic\.com\/recaptcha\//,
      );
      assert.match(csp, /frame-src https:\/\/www\.google\.com\/recaptcha\//);
      assert.ok(!/unsafe-inline|unsafe-eval/.test(csp), csp);
      assert.match(csp, /connect-src 'self';/); // background send to this site only, no other host
      for (const page of ["index.html", "privacy.html", "thanks.html"]) {
        await pg.goto(`${site.base}/${page}`);
        const c = await pg.getAttribute("meta[http-equiv=Content-Security-Policy]", "content");
        assert.ok(!/google/.test(c), `${page} must not allow Google`);
        assert.match(c, /connect-src 'none'/);
      }
      // once Google's widget has loaded it adds this field: an unsolved challenge must not be submitted
      await pg.goto(site.base + "/contact.html");
      await pg.evaluate(
        "(() => { const t = document.createElement('textarea'); t.name = 'g-recaptcha-response'; document.getElementById('contactform').appendChild(t); })()",
      );
      await pg.fill("#ct-message", "A genuine question about rule syntax.");
      await pg.click("#ct-send");
      assert.match(await text(pg, "#ct-msg"), /not a robot/);
      assert.equal(site.posts.length, 0);
      await pg.evaluate("document.querySelector('[name=g-recaptcha-response]').value = 'token'");
      await pg.click("#ct-send");
      await pg.locator("#ct-sent").waitFor({ state: "visible" });
      assert.equal(site.posts.length, 1);
      assert.equal(site.posts[0].form.get("g-recaptcha-response"), "token");
      assert.deepEqual(errors, []);
    } finally {
      await ctx.close();
      site.server.close();
    }
  },
);

test(
  "privacy note exists, matches what the app does, and is linked from every page",
  { skip },
  async () => {
    const site = await startSite();
    const ctx = await browser.newContext();
    const pg = await ctx.newPage();
    try {
      await pg.goto(site.base + "/privacy.html");
      const body = await text(pg, "main");
      for (const must of ["90 days", "reCAPTCHA", "local storage", "Netlify"])
        assert.ok(body.includes(must), must);
      // the contact address may be shown as text or only as a mailto: link
      const mail = await pg.getAttribute("main a[href^='mailto:']", "href");
      assert.equal(
        mail,
        "mailto:rksharma.3195@gmail.com",
        "privacy page links to the contact email",
      );
      for (const page of ["index.html", "contact.html", "thanks.html"]) {
        await pg.goto(`${site.base}/${page}`);
        assert.equal(
          await pg.getAttribute("footer a[href='privacy.html']", "href"),
          "privacy.html",
          page,
        );
      }
    } finally {
      await ctx.close();
      site.server.close();
    }
  },
);

test("every page has a favicon and the policy allows it", { skip }, async () => {
  const site = await startSite();
  const ctx = await browser.newContext();
  const pg = await ctx.newPage();
  const problems = [];
  pg.on("console", (m) => {
    if (/content security policy|refused to/i.test(m.text())) problems.push(m.text());
  });
  try {
    for (const page of ["index.html", "contact.html", "privacy.html", "thanks.html"]) {
      await pg.goto(`${site.base}/${page}`);
      const icons = await pg.$$eval("link[rel~='icon']", (ls) =>
        ls.map((l) => l.href.slice(0, 22)),
      );
      assert.ok(icons.length >= 1, `${page} has an icon link`);
      for (const [scheme, line, dot] of [
        ["light", "rgb(255, 255, 255)", "rgb(240, 160, 143)"],
        ["dark", "rgb(18, 32, 46)", "rgb(168, 58, 46)"],
      ]) {
        await pg.emulateMedia({ colorScheme: scheme });
        const drawn = await pg.$eval("header svg.logo", (el) => [
          getComputedStyle(el.querySelector(".logo-line")).stroke,
          getComputedStyle(el.querySelector(".logo-dot")).fill,
        ]);
        assert.deepEqual(drawn, [line, dot], `${page} draws the logo in ${scheme}`);
      }
      assert.ok(
        icons.every((h) => h.startsWith("data:")),
        `${page} icons are inline data: URIs, so the img-src policy stays strict`,
      );
    }
    assert.deepEqual(problems, []);
  } finally {
    await ctx.close();
    site.server.close();
  }
});

test(
  "contact: a failed send keeps the message, shows an error, and allows a retry",
  { skip },
  async () => {
    const site = await startSite();
    site.state.fail = true;
    const ctx = await browser.newContext();
    const pg = await ctx.newPage();
    try {
      await pg.goto(site.base + "/contact.html");
      await pg.fill("#ct-message", "Please keep this text if sending fails.");
      await pg.click("#ct-send");
      await pg.locator("#ct-msg.error").waitFor();
      assert.match(await text(pg, "#ct-msg"), /could not be sent/);
      assert.equal(await pg.locator("#ct-sent").isHidden(), true);
      assert.equal(await pg.locator("#contactform").isVisible(), true);
      assert.equal(await pg.inputValue("#ct-message"), "Please keep this text if sending fails.");
      assert.equal(await pg.isDisabled("#ct-send"), false);
      assert.equal(await text(pg, "#ct-send"), "Send message");
      site.state.fail = false;
      await pg.click("#ct-send");
      await pg.locator("#ct-sent").waitFor({ state: "visible" });
      assert.equal(site.posts.length, 1);
    } finally {
      await ctx.close();
      site.server.close();
    }
  },
);

test(
  "contact: double-clicking Send posts once, and 'Send another message' gives a clean form",
  { skip },
  async () => {
    const site = await startSite();
    const ctx = await browser.newContext();
    const pg = await ctx.newPage();
    try {
      await pg.goto(site.base + "/contact.html");
      await pg.fill("#ct-message", "Only send this one time, please.");
      await pg.fill("#ct-name", "Sam");
      await pg.dblclick("#ct-send");
      await pg.locator("#ct-sent").waitFor({ state: "visible" });
      assert.equal(site.posts.length, 1);
      await pg.click("#ct-again");
      assert.equal(await pg.locator("#contactform").isVisible(), true);
      assert.equal(await pg.locator("#ct-sent").isHidden(), true);
      assert.equal(await pg.inputValue("#ct-message"), "");
      assert.equal(await pg.inputValue("#ct-name"), "");
      assert.equal(await text(pg, "#ct-count"), "0 / 3000");
      assert.equal(await pg.isDisabled("#ct-send"), false);
      assert.equal(await ev(pg, "document.activeElement.id"), "ct-message");
    } finally {
      await ctx.close();
      site.server.close();
    }
  },
);

test(
  "contact: without fetch it falls back to a normal form post and the thanks page",
  { skip },
  async () => {
    const site = await startSite();
    const ctx = await browser.newContext();
    const pg = await ctx.newPage();
    await pg.addInitScript("delete window.fetch;");
    try {
      await pg.goto(site.base + "/contact.html");
      await pg.fill("#ct-message", "Old browser without fetch sends this.");
      await Promise.all([pg.waitForURL("**/thanks.html"), pg.click("#ct-send")]);
      assert.equal(site.posts.length, 1);
      assert.equal(site.posts[0].form.get("form-name"), "contact");
      assert.match(await text(pg, "h2"), /Thanks, your message was sent/);
    } finally {
      await ctx.close();
      site.server.close();
    }
  },
);

// ---------- 0.2: background worker, archives, noise controls, views, redaction, accessibility ----------
const zip = require("../testlib/zip");
const SAMPLE = fs.readFileSync(SAMPLE_PATH);
const write = (name, data) => {
  const f = path.join(tmp(), name);
  fs.writeFileSync(f, data);
  return f;
};

test(
  "the background worker cannot reach the network, even on a host that sends no headers",
  { skip },
  async () => {
    for (const plain of [true, false]) {
      const site = await startSite({ plain }),
        other = await startSite({ plain: true });
      const hits = [];
      for (const s of [site, other])
        s.server.on("request", (r) => {
          if (r.url.includes("leak")) hits.push(r.url);
        });
      const ctx = await browser.newContext();
      const pg = await ctx.newPage();
      try {
        await pg.goto(site.base + "/");
        await loadSample(pg);
        assert.equal(pg.workers().length, 1, "analysis runs in a worker");
        const out = await pg.workers()[0].evaluate(
          async (bases) => {
            const r = [];
            for (const b of bases) {
              try {
                await fetch(b + "/leak-fetch", { mode: "no-cors" });
                r.push("fetch sent");
              } catch (e) {
                r.push("blocked");
              }
              try {
                await new Promise((ok, no) => {
                  const x = new XMLHttpRequest();
                  x.open("GET", b + "/leak-xhr");
                  x.onload = ok;
                  x.onerror = no;
                  x.send();
                });
                r.push("xhr sent");
              } catch (e) {
                r.push("blocked");
              }
            }
            return r;
          },
          [site.base, other.base],
        );
        assert.deepEqual(out, ["blocked", "blocked", "blocked", "blocked"]);
        assert.deepEqual(hits, []);
      } finally {
        await ctx.close();
        site.server.close();
        other.server.close();
      }
    }
  },
);

test(
  "without worker support the app still works, and refuses rules it could not stop",
  { skip },
  async () => {
    const ctx = await browser.newContext();
    const pg = await ctx.newPage();
    await pg.addInitScript("delete window.Worker;");
    await pg.goto(URL);
    await loadSample(pg);
    assert.match(await text(pg, "#stats"), /18 \(64%\)/);
    await pg.click("#tab-btn-rules");
    await pg.setInputFiles("#rule-import", write("slow.yml", SLOW_RULE));
    await pg.locator("#rule-import-msg.error", { hasText: "may never finish" }).waitFor();
    await ctx.close();
  },
);

ui(
  "zip: nested, gzipped and stored entries load; junk is ignored; bad zips are reported",
  async (pg) => {
    const one = (i) => JSON.stringify({ Records: [{ ...sampleRecords()[i], eventID: "z" + i }] });
    await pg.setInputFiles(
      "#file",
      write(
        "logs.zip",
        zip({
          "AWSLogs/a.json": one(1),
          "AWSLogs/b.json.gz": zlib.gzipSync(one(2)),
          "AWSLogs/x.csv": "eventName,eventTime\nFoo,2026-01-01T00:00:00Z\n",
          "AWSLogs/CloudTrail-Digest/d.json.gz": "junk",
          "__MACOSX/._a.json": "junk",
          "readme.txt": "hi",
          "dir/": "",
          "AWSLogs/broken.json": "{oops",
        }),
      ),
    );
    await pg.locator("#import-status.error", { hasText: "broken.json" }).waitFor();
    assert.match(await text(pg, "#import-status"), /Added 3 new/);
    assert.match(
      await text(pg, "#files"),
      /logs\.zip: 3 events from 3 files, 3 other files ignored, 1 file failed/,
    );
    await pg.setInputFiles(
      "#file",
      write("stored.zip", zip({ "s.json": one(3) }, { store: true })),
    );
    await pg.waitForSelector("#tl tbody tr");
    assert.match(await text(pg, "#stats"), /4 events analysed/);
    await pg.click("#tab-btn-import");
    await pg.setInputFiles("#file", write("fake.zip", "not a zip"));
    await pg.locator("#import-status.error", { hasText: "not a readable zip" }).waitFor();
  },
);

ui("choosing a folder loads every log in it as one entry", async (pg) => {
  const d = path.join(tmp(), "trail-logs");
  fs.mkdirSync(path.join(d, "2026/11"), { recursive: true });
  fs.writeFileSync(path.join(d, "2026/11/a.json.gz"), zlib.gzipSync(SAMPLE));
  fs.writeFileSync(path.join(d, "b.json"), SAMPLE);
  fs.writeFileSync(path.join(d, "notes.md"), "x");
  await pg.setInputFiles("#folder", d);
  await pg.waitForSelector("#tl tbody tr");
  assert.match(await text(pg, "#stats"), /28 events analysed/);
  await pg.click("#tab-btn-import");
  assert.match(
    await text(pg, "#files"),
    /trail-logs\/: 56 events from 2 files, 28 already loaded, 1 other file ignored/,
  );
});

const SLOW_RULE =
  "id: SLOW-1\nname: Slow\nseverity: low\ndescription: d\nwhen: {path: userAgent, op: regex, value: '^(a+)+$'}\n";
ui(
  "a rule that never finishes is stopped and switched off, and the data comes back",
  async (pg) => {
    const recs = sampleRecords();
    recs[3].userAgent = "a".repeat(60) + "!";
    await pg.setInputFiles("#file", write("a.json", JSON.stringify({ Records: recs })));
    await pg.waitForSelector("#tl tbody tr");
    await pg.click("#tab-btn-rules");
    await pg.setInputFiles("#rule-import", write("slow.yml", SLOW_RULE));
    await pg
      .locator("#rule-import-msg", { hasText: "Possibly slow regular expression in SLOW-1" })
      .waitFor();
    const t = Date.now();
    await pg.click("#tab-btn-timeline");
    await pg.fill("#q", "contractor");
    assert.ok(Date.now() - t < 1500, "page stays usable meanwhile");
    await pg.fill("#q", "");
    await pg
      .locator("#import-status.error", { hasText: "SLOW-1 took too long" })
      .waitFor({ state: "attached", timeout: 15000 });
    assert.match(await text(pg, "#stats"), /28 events analysed/);
    await pg.click("#tab-btn-rules");
    assert.equal((await pg.isChecked("#rule-SLOW-1").catch(() => null)) || false, false);
    assert.deepEqual(await ev(pg, "JSON.parse(localStorage['traillens.disabled'])"), ["SLOW-1"]);
    // the same for "Test against loaded events", which must not switch anything off
    await pg.click("#addrule summary");
    await pg.fill("#rf-name", "n");
    await pg.fill("#rf-desc", "d");
    await pg.click("#rf-addcond");
    await pg.fill("#rf-conds input[aria-label='Field path']", "userAgent");
    await pg.selectOption("#rf-conds select[aria-label=Operator]", "regex");
    await pg.fill("#rf-conds input[aria-label=Value]", "^(a+)+$");
    await pg.click("#rf-preview");
    await pg.locator("#rf-msg.error", { hasText: "took too long" }).waitFor({ timeout: 15000 });
    await pg.click("#tab-btn-timeline");
    await pg.waitForSelector("#tl tbody tr");
    assert.match(await text(pg, "#stats"), /28 events analysed/);
  },
);

ui(
  "quieting: from the detail panel, counted, shown on request, removable, remembered",
  async (pg) => {
    await loadSample(pg);
    await pg.locator("#tl tbody button.open", { hasText: "created the IAM user" }).click();
    await pg.click("#d-body button[data-quiet=TL-006]");
    assert.match(await text(pg, "#stats"), /17 \(61%\)/);
    assert.match(await text(pg, "#quiet-count"), /1 flag on 1 event hidden/);
    await pg.check("#show-quiet");
    assert.match(await text(pg, "#tl tbody"), /1 flag quieted/);
    await pg.locator("#tl tbody button.open", { hasText: "AdministratorAccess" }).click();
    assert.equal(await count(pg, "#d-body button[data-quiet]"), 0); // critical
    await pg.keyboard.press("Escape");
    await pg.click("#tab-btn-rules");
    await pg.click("#quietbox summary");
    assert.match(await text(pg, "#quiet-list"), /Actor asha\.devops: TL-006 IAM user created/);
    await pg.fill("#qf-value", "*");
    await pg.click("#quietform button");
    assert.match(await text(pg, "#quiet-msg"), /every actor/);
    await pg.selectOption("#qf-kind", "ip");
    await pg.fill("#qf-value", "192.0.2.0/24");
    await pg.click("#quietform button");
    assert.match(await text(pg, "#quiet-msg"), /It hides \d+ flags/);
    await pg.click("#tab-btn-timeline");
    assert.equal(await count(pg, "#chips button[data-sev=critical]"), 1); // critical still shown
    await pg.reload();
    await loadSample(pg);
    assert.equal(await pg.isVisible("#quiet-note"), true);
    await pg.click("#tab-btn-rules");
    await pg.click("#quietbox summary");
    await pg.locator("#quiet-list button").first().click();
    await pg.locator("#quiet-list button").first().click();
    await pg.click("#tab-btn-timeline");
    assert.match(await text(pg, "#stats"), /18 \(64%\)/);
  },
);

ui("network names, tactic filter and saved views", async (pg) => {
  await loadSample(pg);
  await pg.click("#tab-btn-rules");
  await pg.click("#netbox summary");
  await pg.fill("#nf-cidr", "203.0.113.0/24");
  await pg.fill("#nf-label", "Office <b>");
  await pg.click("#netform button");
  await pg.click("#tab-btn-timeline");
  assert.match(await text(pg, "#tl tbody"), /203\.0\.113\.10\s*Office <b>/);
  await pg.selectOption("#tactic", "exfiltration");
  assert.equal(await count(pg, "#tl tbody tr"), 1);
  await pg.click("#view-save");
  await pg.fill("#view-name", "Data leaving");
  await pg.keyboard.press("Enter");
  await pg.selectOption("#tactic", "");
  await pg.fill("#q", "root");
  await pg.reload();
  await loadSample(pg);
  await pg.selectOption("#view", { label: "Data leaving" });
  assert.equal(await count(pg, "#tl tbody tr"), 1);
  assert.equal(await pg.inputValue("#tactic"), "exfiltration");
  await pg.click("#view-del");
  assert.equal(await count(pg, "#view option"), 1);
});

ui("export: redacted download, current-view option, every format", async (pg) => {
  await loadSample(pg);
  await pg.fill("#q", "contractor.lee");
  const shown = await count(pg, "#tl tbody tr");
  await pg.click("#tab-btn-export");
  await pg.check("#exp-view");
  assert.match(await text(pg, "#preview-note"), new RegExp(`${shown} of 28`));
  await pg.uncheck("#exp-view");
  await pg.check("#exp-redact");
  await pg.check("#exp-names");
  for (const f of ["md", "html", "csv", "json", "sarif"]) {
    await pg.check(`input[name=fmt][value=${f}]`);
    const [dl] = await Promise.all([pg.waitForEvent("download"), pg.click("#download")]);
    assert.equal(dl.suggestedFilename(), `traillens-report.${f}`);
    const out = fs.readFileSync(await dl.path(), "utf8");
    assert.ok(out.length > 500);
    assert.ok(
      !/asha\.devops|contractor\.lee|192\.0\.2\.99|111122223333|00000000-0000-4000/.test(out),
      f,
    );
  }
});

ui("raw JSON in the detail panel comes from the worker", async (pg) => {
  await loadSample(pg);
  await pg.locator("#tl tbody button.open").first().click();
  await pg.click("#d-json summary");
  await pg.locator("#d-raw", { hasText: '"eventName": "ConsoleLogin"' }).waitFor();
});

const AXE = fs.readFileSync(require.resolve("axe-core/axe.min.js"), "utf8");
for (const theme of ["light", "dark"]) {
  ui(
    `accessibility: no axe violations on any screen (${theme})`,
    async (pg) => {
      await pg.selectOption("#theme", theme);
      await loadSample(pg);
      const check = async (where) => {
        await pg.waitForTimeout(250); // let colour transitions finish before contrast is measured
        const r = await pg.evaluate(async (src) => {
          if (!window.axe) (0, eval)(src);
          return (await window.axe.run({ preload: false })).violations.map(
            (v) =>
              `${v.id}: ${v.nodes
                .slice(0, 3)
                .map((n) => n.target.join(" "))
                .join(", ")}`,
          );
        }, AXE);
        assert.deepEqual(r, [], where);
      };
      await check("timeline");
      await pg.locator("#tl tbody button.open").first().click();
      await check("detail panel");
      await pg.keyboard.press("Escape");
      await pg.click(".todo summary");
      await pg.waitForSelector(".todo ol");
      await pg.click("#time-btn");
      await check("checklist and time range");
      await pg.locator("#tl td.actor button").first().click();
      await check("identity page");
      await pg.click("#tab-btn-rules");
      for (const d of ["#addrule", "#quietbox", "#acctbox", "#netbox"])
        await pg.click(d + " > summary");
      await pg.click("#rf-addcond");
      await pg.click("#expand-all");
      await check("rules");
      for (const t of ["import", "export", "why"]) {
        await pg.click("#tab-btn-" + t);
        await check(t);
      }
      for (const p of ["contact", "privacy", "thanks"]) {
        await pg.goto(URL.replace("index", p));
        await check(p);
      }
    },
    { bypassCSP: true },
  );
}

ui(
  "accessibility: 400% zoom (320px wide) needs no sideways scrolling on any screen",
  async (pg) => {
    await loadSample(pg);
    for (const t of ["timeline", "rules", "export", "why", "import"]) {
      await pg.click("#tab-btn-" + t);
      if (t === "rules")
        for (const d of ["#addrule", "#quietbox", "#acctbox", "#netbox"])
          await pg.click(d + " > summary");
      if (t === "rules") await pg.click("#expand-all");
      const w = await ev(pg, "document.documentElement.scrollWidth");
      assert.ok(w <= 320, `${t}: ${w}px`);
    }
  },
  { viewport: { width: 320, height: 640 } },
);

ui("accessibility: the rule builder works with the keyboard alone", async (pg) => {
  const tabTo = async (sel) => {
    for (let i = 0; i < 60; i++) {
      if (await pg.evaluate((s) => document.activeElement.matches(s), sel)) return;
      await pg.keyboard.press("Tab");
    }
    throw new Error("cannot reach " + sel);
  };
  await pg.focus("#tab-btn-import");
  await pg.keyboard.press("ArrowRight");
  await pg.keyboard.press("ArrowRight");
  await tabTo("#addrule summary");
  await pg.keyboard.press("Enter");
  await tabTo("#rf-name");
  await pg.keyboard.type("Bucket made");
  await tabTo("#rf-desc");
  await pg.keyboard.type("{{actor} made {{resource}".replace(/\{\{/g, "{"));
  await tabTo("#rf-events");
  await pg.keyboard.type("CreateBucket");
  await tabTo("#rf-addcond");
  await pg.keyboard.press("Enter");
  await pg.keyboard.type("requestParameters.bucketName");
  await tabTo("select[aria-label=Operator]");
  await pg.keyboard.type("starts");
  await tabTo("input[aria-label=Value]");
  await pg.keyboard.type("acme");
  await tabTo("#rf-save");
  await pg.keyboard.press("Enter");
  assert.match(await text(pg, "#rf-msg"), /Saved as CUSTOM-001/);
  assert.equal(
    await ev(pg, "JSON.parse(localStorage['traillens.custom'])[0].when.op"),
    "startswith",
  );
});

ui("clearing data or deleting a rule while it is still running causes no errors", async (pg) => {
  const recs = sampleRecords(),
    big = [];
  for (let i = 0; i < 1500; i++) for (const r of recs) big.push({ ...r, eventID: i + r.eventID });
  await pg.setInputFiles("#file", write("big.json", JSON.stringify({ Records: big })));
  await pg.waitForSelector("#tl tbody tr");
  await pg.click("#tab-btn-rules");
  const rule = (id) =>
    write(
      id + ".yml",
      `id: ${id}\nname: n\nseverity: low\ndescription: d\nevents: [CreateBucket]\n`,
    );
  await pg.setInputFiles("#rule-import", rule("A-1"));
  await pg.locator("#rule-import-msg", { hasText: "Imported 1" }).waitFor();
  const li = pg.locator("#rulelist li.rule", { hasText: "A-1" });
  await li.getByRole("button", { name: "Delete" }).click();
  await li.getByRole("button", { name: "Click again" }).click();
  await pg.setInputFiles("#rule-import", rule("A-2"));
  await pg.evaluate(
    "document.getElementById('clear').click(); document.getElementById('sample').click();",
  );
  await pg.waitForSelector("#tl tbody tr");
  await eventually(async () => assert.match(await text(pg, "#stats"), /28 events analysed/));
  await pg.click("#tab-btn-rules");
  await pg
    .locator("#rulelist li.rule", { hasText: "A-2" })
    .filter({ hasText: "Show 1 match" })
    .waitFor();
});

ui("a rule imported while a file is still loading is run on that file", async (pg) => {
  const recs = sampleRecords(),
    big = [];
  for (let i = 0; i < 2000; i++) for (const r of recs) big.push({ ...r, eventID: i + r.eventID });
  const text1 = JSON.stringify({ Records: big });
  // start the import and add the rule before the worker can answer
  await pg.evaluate(
    async ([data, yml]) => {
      const put = (id, name, t) => {
        const dt = new DataTransfer();
        dt.items.add(new File([t], name));
        const el = document.getElementById(id);
        el.files = dt.files;
        el.dispatchEvent(new Event("change"));
      };
      put("file", "big.json", data);
      put("rule-import", "r.yml", yml);
    },
    [text1, "id: B-1\nname: n\nseverity: low\ndescription: d\nevents: [CreateBucket]\n"],
  );
  await pg.waitForSelector("#tl tbody tr");
  await pg.click("#tab-btn-rules");
  await pg
    .locator("#rulelist li.rule", { hasText: "B-1" })
    .filter({ hasText: "Show 2,000 matches" })
    .waitFor({ timeout: 10000 });
});

ui(
  "sequences: shown in the detail panel, followed on the Timeline, recomputed as files are added",
  async (pg) => {
    const recs = sampleRecords();
    // the root sign-in arrives in a second file: only then is the sequence complete
    await pg.setInputFiles(
      "#file",
      write(
        "a.json",
        JSON.stringify({
          Records: recs.filter(
            (r) => !(r.eventName === "ConsoleLogin" && r.userIdentity.type === "Root"),
          ),
        }),
      ),
    );
    await pg.waitForSelector("#tl tbody tr");
    assert.ok(!/account takeover/.test(await text(pg, "#tl tbody")));
    await pg.click("#tab-btn-import");
    await pg.setInputFiles("#file", SAMPLE_PATH);
    await pg.locator("#import-status", { hasText: "Added 1 new" }).waitFor({ state: "attached" });
    const row = pg.locator("#tl tbody button.open", { hasText: "looks like an account takeover" });
    assert.equal(await row.count(), 1);
    await row.click();
    assert.equal(await count(pg, "#d-body .chain li"), 4);
    await pg.click("#d-body button[data-chain]");
    assert.equal(await count(pg, "#tl tbody tr"), 4);
    assert.match(await text(pg, "#active-filters"), /Sequence: 4 events/);
    await pg.click("#view-save");
    await pg.fill("#view-name", "v");
    await pg.keyboard.press("Enter");
    assert.equal(
      await ev(pg, "'chain' in JSON.parse(localStorage['traillens.views'])[0].f.pivots"),
      false,
    );
    await pg.click("#active-filters .x");
    assert.equal(await count(pg, "#tl tbody tr"), 28);
    await pg.click("#tab-btn-import");
    await pg.click("#clear");
    await pg.click("#sample");
    await pg.waitForSelector("#tl tbody tr");
    assert.equal(
      await pg
        .locator("#tl tbody button.open", { hasText: "looks like an account takeover" })
        .count(),
      1,
    );
  },
);

ui("stats: role sessions count once, and a tiny share is not shown as 0%", async (pg) => {
  const base = sampleRecords()[1],
    many = Array.from({ length: 400 }, (_, i) => ({
      ...base,
      eventID: "n" + i,
      userIdentity: {
        type: "AssumedRole",
        arn: `arn:aws:sts::111122223333:assumed-role/node/i-${i}`,
      },
    }));
  await pg.setInputFiles(
    "#file",
    write("n.json", JSON.stringify({ Records: [...many, sampleRecords()[8]] })),
  );
  await pg.waitForSelector("#tl tbody tr");
  assert.match(await text(pg, "#stats"), /1 \(<1%\)/);
  assert.match(await text(pg, "#stats"), /2 actors/);
});

ui(
  "trusted accounts: sharing is flagged, trusted from the panel, counted as quieted, listed and removable",
  async (pg) => {
    const share = {
      ...sampleRecords()[1],
      eventID: "share",
      eventName: "ModifySnapshotAttribute",
      readOnly: false,
      requestParameters: {
        snapshotId: "snap-1",
        createVolumePermission: { add: { items: [{ userId: "123456789012" }] } },
      },
    };
    await pg.setInputFiles(
      "#file",
      write("s.json", JSON.stringify({ Records: [share, sampleRecords()[2]] })),
    );
    await pg.waitForSelector("#tl tbody tr");
    assert.match(await text(pg, "#tl tbody"), /gave AWS account 123456789012 access to snap-1/);
    await pg.click("#tab-btn-export");
    await pg.check("#exp-redact");
    assert.ok(!/123456789012/.test(await text(pg, "#preview-doc")));
    assert.match(await text(pg, "#preview-doc"), /gave AWS account ACCOUNT-1 access/);
    await pg.click("#tab-btn-timeline");
    await pg.locator("#tl tbody button.open", { hasText: "gave AWS account" }).click();
    await pg.click("#d-body button[data-trust]");
    assert.match(await text(pg, "#stats"), /0 \(0%\)/);
    assert.match(await text(pg, "#quiet-count"), /1 flag on 1 event/);
    await pg.click("#tab-btn-rules");
    await pg.click("#acctbox summary");
    assert.match(await text(pg, "#acct-list"), /123456789012/);
    await pg.fill("#af-id", "12");
    await pg.click("#acctform button");
    assert.match(await text(pg, "#acct-msg"), /12 digits/);
    await pg.click("#acct-list button");
    await pg.click("#tab-btn-timeline");
    assert.match(await text(pg, "#stats"), /1 \(50%\)/);
  },
);
