// RTAM Phase 3b: Runtime UI Audit Script (Playwright + optional @axe-core/playwright)
// Runs inside an optional user-configured Playwright runner image sharing the DAST network.
import fs from "node:fs";
import path from "node:path";
import { createRequire } from "node:module";
import { pathToFileURL } from "node:url";

const require = createRequire(import.meta.url);

const baseURL = process.env.UI_BASE_URL;
const outDir = process.env.UI_EVIDENCE_DIR || "/ui-evidence";
const viewportsRaw = process.env.UI_VIEWPORTS || "375x812,768x1024,1440x900";

const report = {
  base_url: baseURL,
  console_errors: [],
  page_errors: [],
  failed_requests: [],
  overflows: [],
  axe_violations: [],
  journey_errors: [],
  screenshots: [],
};

async function run() {
  if (!baseURL) {
    throw new Error("UI_BASE_URL is required");
  }
  const parsedBase = new URL(baseURL);
  if (parsedBase.protocol !== "http:" && parsedBase.protocol !== "https:") {
    throw new Error(`UI_BASE_URL must use http or https scheme, got ${parsedBase.protocol}`);
  }
  const { chromium } = require("playwright");
  let AxeBuilder = null;
  try {
    ({ default: AxeBuilder } = require("@axe-core/playwright"));
  } catch (err) {
    if (err && err.code !== "MODULE_NOT_FOUND") {
      throw err;
    }
    // Optional dependency; accessibility check runs when installed in the runner image.
  }

  fs.mkdirSync(outDir, { recursive: true });
  const reportPath = path.join(outDir, "ui-audit-report.json");
  const browser = await chromium.launch({ headless: true });
  try {
    for (const vp of viewportsRaw.split(",").map((s) => s.trim()).filter(Boolean)) {
      const [wStr, hStr] = vp.split("x");
      const width = Number(wStr);
      const height = Number(hStr);
      if (!Number.isInteger(width) || !Number.isInteger(height) || width <= 0 || height <= 0) continue;

      const context = await browser.newContext({ viewport: { width, height } });
      const page = await context.newPage();
      page.on("console", (msg) => {
        if (msg.type() === "error") report.console_errors.push(`[${vp}] ${msg.text()}`);
      });
      page.on("pageerror", (err) => report.page_errors.push(`[${vp}] ${err.message}`));
      page.on("response", (res) => {
        if (res.status() >= 400) report.failed_requests.push(`[${vp}] ${res.status()} ${res.url()}`);
      });

      await page.goto(baseURL, { waitUntil: "domcontentloaded", timeout: 20000 });
      await page.waitForLoadState("networkidle", { timeout: 5000 }).catch(() => {});
      const overflow = await page.evaluate(() => document.documentElement.scrollWidth > window.innerWidth + 1);
      if (overflow) {
        report.overflows.push(`horizontal overflow detected at viewport ${vp}`);
      }
      if (AxeBuilder) {
        const res = await new AxeBuilder({ page }).analyze();
        for (const v of res.violations || []) {
          if (v.impact === "critical" || v.impact === "serious") {
            report.axe_violations.push(`[${vp}] ${v.impact}: ${v.id} (${v.help})`);
          }
        }
      }
      const shot = path.join(outDir, `viewport-${vp}.png`);
      await page.screenshot({ path: shot, fullPage: true });
      report.screenshots.push(shot);
      await context.close();
    }
    const journeysDir = process.env.UI_JOURNEYS_DIR;
    if (journeysDir && fs.existsSync(journeysDir)) {
      const files = fs.readdirSync(journeysDir).filter((f) => f.endsWith(".mjs")).sort();
      for (const f of files) {
        const ctx = await browser.newContext({ viewport: { width: 1440, height: 900 } });
        const page = await ctx.newPage();
        page.on("console", (msg) => {
          if (msg.type() === "error") report.console_errors.push(`[journey:${f}] ${msg.text()}`);
        });
        page.on("pageerror", (err) => report.page_errors.push(`[journey:${f}] ${err.message}`));
        page.on("response", (res) => {
          if (res.status() >= 400) report.failed_requests.push(`[journey:${f}] ${res.status()} ${res.url()}`);
        });
        try {
          const mod = await import(pathToFileURL(path.join(journeysDir, f)).href);
          if (typeof mod.default === "function") {
            await mod.default(page, baseURL);
          }
        } catch (err) {
          report.journey_errors.push(`[journey:${f}] ${err.message || err}`);
        } finally {
          await ctx.close();
        }
      }
    }
  } finally {
    await browser.close();
    fs.writeFileSync(reportPath, JSON.stringify(report, null, 2));
  }
  console.log(JSON.stringify(report));
}

run().catch((err) => {
  console.error(err.message || err);
  process.exit(1);
});
