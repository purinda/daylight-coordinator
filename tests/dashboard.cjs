// Run with Node and Playwright. Every request is served from the checkout
// or synthetic counters. No coordinator, owner token or network is needed.
const assert = require("node:assert/strict");
const { test } = require("node:test");
const path = require("node:path");
const { chromium, webkit } = require("playwright");

const midnight = Date.UTC(2026, 11, 27) / 1000;
const day = (age, estimate, countries) => ({
  day_start: midnight - 86400 * age, estimated_accounts: estimate,
  connection_requests: Object.values(countries).reduce((a, b) => a + b, 0),
  requests_by_country: countries
});
const days = [
  day(6, 78, { SG: 121 }), day(5, 93, { DE: 157 }), day(4, 72, { US: 93 }),
  day(3, 89, { AU: 96 }), day(2, 0, {}), day(1, 40, { RO: 52, unknown: 13 }),
  day(0, 64, { GB: 22, AU: 77, US: 41, DE: 17, CA: 14, SG: 12, NL: 9 })
];
const counters = {
  active_registrations: 8, active_pairs: 3, rejected_packets: 9, uptime_seconds: 573042,
  as_of: midnight + 58800, matches_last_hour: Array(60).fill(1),
  matches_last_day: [2, 4, 3, 7, 4, 1, 3, 2, 1, 0, 2, 3, 5, 8, 10, 6, 8, 16, 19, 12, 18, 21, 18, 9]
};

for (const engine of [chromium, webkit]) {
  test(engine.name() + " owner dashboard", async t => {
    const browser = await engine.launch();
    t.after(() => browser.close());
    const page = await browser.newPage({ timezoneId: "Australia/Sydney", viewport: { width: 1152, height: 920 } });
    page.setDefaultTimeout(4000);
    const errors = [];
    page.on("pageerror", e => errors.push(e.message));
    let daily = days;
    await page.route("**/*", route => {
      const { pathname, origin } = new URL(route.request().url());
      if (origin !== "http://127.0.0.1") return route.abort();
      if (pathname === "/api/stats") return route.fulfill({ json: { ...counters, daily_usage: daily } });
      const name = pathname === "/" ? "index.html" : pathname.slice(1);
      if (!["index.html", "dashboard.js", "dashboard.css", "daylight.png"].includes(name)) return route.abort();
      return route.fulfill({ path: path.join(__dirname, "../web", name), headers: {
        "Content-Security-Policy": "default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'"
      } });
    });

    await page.goto("http://127.0.0.1/");
    await page.waitForSelector("main[data-state=ready]");
    const buttons = page.locator("#days button");
    const selected = page.locator("#days [aria-pressed=true] strong");
    const rows = page.locator("#countries li");
    const summary = page.locator("#countrySummary");
    assert.equal(await buttons.count(), 7);
    assert.equal(await selected.textContent(), "64");
    assert.match(await summary.textContent(), /192 requests .*27 Dec UTC/);
    assert.equal(await rows.first().textContent(), "Australia7740.1%");
    const screenshot = async name => {
      if (process.env.DAYLIGHT_RENDER_DIR && engine === chromium)
        await page.screenshot({ path: path.join(process.env.DAYLIGHT_RENDER_DIR, name + ".png"), fullPage: true });
    };
    await screenshot("usage-desktop");
    await page.setViewportSize({ width: 390, height: 844 });
    await screenshot("usage-mobile");
    for (const width of [320, 768, 820, 1160]) {
      await page.setViewportSize({ width, height: 850 });
      assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), width);
    }

    await buttons.nth(1).press("Enter");
    await page.click("#refresh");
    await page.waitForSelector("#refresh:enabled");
    assert.equal(await selected.textContent(), "40");
    assert.equal(await rows.last().textContent(), "Unknown1320%");
    assert.match(await summary.textContent(), /65 requests .*26 Dec UTC/);
    await buttons.nth(2).click();
    assert.equal(await rows.count(), 0);
    assert.match(await page.textContent("#countryHint"), /No internet connection requests/);
    await page.click("[data-range=hour]");
    assert.equal(await page.locator("#bars > div").count(), 60);

    const update = async value => {
      daily = value;
      await page.click("#refresh");
      await page.waitForSelector("#refresh:enabled");
    };
    await update([day(0, 4, { US: 10, AU: 9, DE: 8, GB: 7, SG: 6, RO: 5, CA: 4, FR: 3 })]);
    assert.equal(await page.getAttribute("#countries", "tabindex"), "0");
    await update([day(0, null, { unknown: 1 })]);
    assert.equal(await selected.textContent(), "—");
    assert.match(await summary.textContent(), /1 request ·/);
    assert.equal(await rows.first().textContent(), "Unknown1100%");
    await update(undefined);
    assert.equal(await page.isHidden("#origins"), true);
    assert.equal(await rows.count(), 0);
    assert.equal(await buttons.count(), 0);
    await update([day(0, 1, { "<b>unsafe</b>": 1 })]);
    assert.equal(await page.isHidden("#usage"), true);
    assert.equal(await page.isVisible("#retry"), true);
    daily = [day(0, 0, {})];
    await page.click("#retry");
    await page.waitForSelector("main[data-state=ready]");
    assert.equal(await selected.textContent(), "0");
    assert.deepEqual(errors, []);
  });
}
