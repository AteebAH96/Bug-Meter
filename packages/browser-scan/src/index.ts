import { chromium, type Browser, type BrowserContext, type Page } from "playwright";
import { safeGet, UnsafeDestinationError, type SafeUrlOptions } from "@bug-meter/network";
import { AxeBuilder } from "@axe-core/playwright";
import { runLighthouseAudits } from "./lighthouse.js";
export { runLoggedInChecks, type LoggedInCredential, type LoggedInRecipe } from "./logged-in.js";

export type BrowserCheckStatus = "pass" | "fail" | "warn" | "not_verified" | "not_applicable";
export type BrowserCheckResult = { checkId: string; status: BrowserCheckStatus; reason?: string; evidence?: string; details?: string[]; viewport?: number };
export type BrowserIssue = {
  checkId: string; category: "security" | "functionality" | "ui_ux" | "accessibility"; severity: "critical" | "high" | "medium" | "low"; confidence: "confirmed" | "likely" | "heuristic";
  pageUrl: string; viewport?: number; selector?: string; boundingBox?: { x: number; y: number; width: number; height: number };
  evidence: string; explanation: string; recommendedFix: string; fixPrompt: string;
};
export type CapturedScreenshot = { pageUrl: string; viewport: number; kind: "viewport" | "full_page"; bytes: Buffer };
export type PageCapture = { url: string; statusCode?: number; title?: string; checkResults: BrowserCheckResult[] };
export type BrowserScanResult = { pages: PageCapture[]; issues: BrowserIssue[]; screenshots: CapturedScreenshot[]; consoleEvents: string[]; networkFailures: string[] };
export type BrowserScanOptions = SafeUrlOptions & { maxPages: number; maxNetworkRequests: number; maxResourceBytes: number; maxTotalBytes: number; maxScreenshotBytes: number; timeoutMs: number; runLighthouse?: boolean; activeSecurityChecks?: boolean; signal?: AbortSignal };

const widths = [390, 768, 1280, 1440] as const;
const maxBrowserOutput = 100;
const unsafeHeaders = new Set(["content-encoding", "content-length", "transfer-encoding", "connection", "set-cookie", "set-cookie2"]);
type HeaderMap = Record<string, string | string[] | undefined>;

export async function scanPublicSite(url: string, options: BrowserScanOptions): Promise<BrowserScanResult> {
  const browser = await chromium.launch({ headless: true, args: ["--disable-background-networking", "--disable-component-update", "--disable-default-apps", "--disable-quic", "--force-webrtc-ip-handling-policy=disable_non_proxied_udp", "--no-first-run", "--disable-sync", "--metrics-recording-only"] });
  let result: BrowserScanResult;
  try { result = await scanWithBrowser(browser, url, options); }
  finally { await browser.close(); }
  if (options.runLighthouse && result.pages.length > 0 && !options.signal?.aborted) {
    const pageUrl = result.pages.find((page) => page.statusCode && page.statusCode < 400)?.url ?? url;
    const audits = await runLighthouseAudits(pageUrl, { ...(options.allowLocalTargets ? { allowLocalTargets: true } : {}), maxConnections: Math.min(options.maxNetworkRequests, 80), maxBytes: Math.min(options.maxTotalBytes, 30_000_000), maxResponseBytes: Math.min(options.maxResourceBytes * 10, 10_000_000), timeoutMs: options.timeoutMs, ...(options.signal ? { signal: options.signal } : {}) });
    const page = result.pages.find((item) => item.url === publicUrl(pageUrl)) ?? result.pages[0];
    if (page) page.checkResults.push(...audits);
  }
  return result;
}

async function scanWithBrowser(browser: Browser, startUrl: string, options: BrowserScanOptions): Promise<BrowserScanResult> {
  const start = new URL(startUrl);
  const context = await browser.newContext({ javaScriptEnabled: true, serviceWorkers: "block", acceptDownloads: false, ignoreHTTPSErrors: false });
  const result: BrowserScanResult = { pages: [], issues: [], screenshots: [], consoleEvents: [], networkFailures: [] };
  const discovered = new Set<string>();
  const pending: string[] = [start.toString()];
  const requestBudget = { remaining: options.maxNetworkRequests, bytes: options.maxTotalBytes };
  const responseHeaders = new Map<string, HeaderMap>();
  const scriptSecurity = { checks: [] as BrowserCheckResult[], issues: [] as Omit<BrowserIssue, "pageUrl">[] };
  const screenshotBudget = { remaining: options.maxScreenshotBytes };
  const robotRules = await getRobotsRules(startUrl, options, requestBudget);

  try {
    await installSafeNetworkRoute(context, options, result, requestBudget, responseHeaders, start, scriptSecurity);
    await context.routeWebSocket("**/*", (webSocket) => webSocket.close());
    while (pending.length > 0 && result.pages.length < options.maxPages) {
      if (options.signal?.aborted) break;
      const url = pending.shift();
      if (!url || discovered.has(url)) continue;
      discovered.add(url);
      if (isDisallowed(url, start, robotRules)) {
        result.pages.push({ url: publicUrl(url), checkResults: [{ checkId: "crawl.robots_txt", status: "not_verified", reason: "Page excluded by robots.txt." }] });
        continue;
      }
      const page = await context.newPage();
      try {
        const capture = await scanPage(page, url, options, result, screenshotBudget, responseHeaders.get(url));
        result.pages.push(capture.page);
        result.issues.push(...capture.issues);
        if (!capture.html) continue;
        let linkChecks = 0;
        for (const candidate of capture.links) {
          if (linkChecks >= 25 || options.signal?.aborted) break;
          const normalized = normalizeAnyHttpUrl(candidate, start);
          const crawlUrl = normalizeCrawlUrl(candidate, start);
          if (crawlUrl && isDisallowed(crawlUrl, start, robotRules)) continue;
          if (normalized && requestBudget.remaining > 0) {
            linkChecks += 1;
            try {
              const link = await budgetedGet(normalized, options, requestBudget, Math.min(128_000, options.maxResourceBytes));
              if (link.status >= 400) result.issues.push({ checkId: "links.status", category: "functionality", severity: link.status >= 500 ? "high" : "medium", confidence: "confirmed", pageUrl: publicUrl(url), selector: `a[href=\"${new URL(normalized).pathname.slice(0, 150)}\"]`, evidence: `Linked address returned HTTP ${link.status}.`, explanation: "A link on this page leads to an address that returns an HTTP error.", recommendedFix: "Update the link to a working page or restore the missing route.", fixPrompt: `Fix the link to ${publicUrl(normalized)} because it returned HTTP ${link.status}.` });
            } catch (error) {
              if (!options.signal?.aborted) pushBounded(result.networkFailures, `${publicUrl(normalized)}: link check failed (${safeErrorReason(error)})`);
            }
          }
          if (!crawlUrl || pending.length + discovered.size >= options.maxPages * 4 || discovered.has(crawlUrl)) continue;
          pending.push(crawlUrl);
        }
      } catch (error) {
        result.pages.push({ url: publicUrl(url), checkResults: [{ checkId: "page.load", status: "not_verified", reason: safeErrorReason(error) }] });
        pushBounded(result.networkFailures, `${publicUrl(url)}: ${safeErrorReason(error)}`);
      } finally { await page.close(); }
    }
  } finally { await context.close(); }
  if (result.pages.length > 0 && !options.signal?.aborted) {
    const root = result.pages[0]!;
    for (const id of ["security.source_maps", "security.exposed_secret"]) {
      const findings = scriptSecurity.checks.filter((check) => check.checkId === id);
      if (findings.length) {
        const status = findings.some((check) => check.status === "fail") ? "fail" : findings.some((check) => check.status === "warn") ? "warn" : "pass";
        const existing = root.checkResults.find((check) => check.checkId === id);
        if (existing) { existing.status = status; existing.evidence = status === "fail" ? "A supported credential pattern was detected in public page source or a same-origin JavaScript asset; the matched value was masked." : status === "warn" ? "A public source map reference was found in page source or a same-origin JavaScript asset." : "No supported credential pattern or source map reference was found in inspected public source."; }
        else root.checkResults.push({ checkId: id, status, evidence: status === "fail" ? "A supported credential pattern was detected in a same-origin JavaScript asset; the matched value was masked." : status === "warn" ? "A same-origin JavaScript asset references a source map; map contents were not fetched." : "No supported credential pattern or source map reference was found in inspected same-origin JavaScript assets." });
      }
    }
    result.issues.push(...scriptSecurity.issues.map((issue) => ({ ...issue, pageUrl: publicUrl(startUrl) })));
    const probe = options.activeSecurityChecks ? await probeSensitivePaths(startUrl, options, requestBudget) : null;
    const firstPage = root;
    if (!options.activeSecurityChecks) firstPage.checkResults.push({ checkId: "security.active_exposure", status: "not_verified", reason: "Sensitive file probes require verified ownership and an active full scan." });
    else {
      const active = probe?.exposed ?? [];
      const complete = probe?.completed === probe?.total;
      firstPage.checkResults.push({ checkId: "security.active_exposure", status: active.length ? "fail" : complete ? "pass" : "not_verified", evidence: active.length ? `${active.length} sensitive public file(s) were confirmed by response content.` : complete ? "No sensitive files were confirmed in the ownership-authorized probe set." : `Only ${probe?.completed ?? 0} of ${probe?.total ?? 0} safe file probes received a response.` });
      result.issues.push(...active.map((item) => ({ checkId: "security.active_exposure", category: "security" as const, severity: "critical" as const, confidence: "confirmed" as const, pageUrl: item.url, evidence: item.evidence, explanation: "A public response contains content consistent with a private environment or repository configuration file.", recommendedFix: "Remove public access, rotate any exposed credentials, and review access logs.", fixPrompt: `Remove public access to the confirmed sensitive file at ${item.url} and rotate any credentials it contained.` })));
    }
  }
  if (pending.length > 0) result.pages.push({ url: publicUrl(startUrl), checkResults: [{ checkId: "crawl.page_limit", status: "not_verified", reason: `Crawl stopped at the configured limit of ${options.maxPages} pages.` }] });
  return result;
}

async function installSafeNetworkRoute(context: BrowserContext, options: BrowserScanOptions, result: BrowserScanResult, budget: { remaining: number; bytes: number }, responseHeaders: Map<string, HeaderMap>, start: URL, scriptSecurity: { checks: BrowserCheckResult[]; issues: Omit<BrowserIssue, "pageUrl">[] }): Promise<void> {
  await context.route("**/*", async (route) => {
    const request = route.request();
    const protocol = (() => { try { return new URL(request.url()).protocol; } catch { return ""; } })();
    if (protocol !== "http:" && protocol !== "https:") { await route.abort("blockedbyclient"); return; }
    if (request.method() !== "GET") {
      pushBounded(result.networkFailures, `${publicUrl(request.url())}: blocked non-GET ${request.method()} request`);
      await route.abort("blockedbyclient");
      return;
    }
    if (budget.remaining <= 0) { pushBounded(result.networkFailures, `${publicUrl(request.url())}: scan request limit reached`); await route.abort("blockedbyclient"); return; }
    budget.remaining -= 1;
    try {
      const response = await budgetedGet(request.url(), options, budget, options.maxResourceBytes);
      responseHeaders.set(request.url(), response.headers);
      const assetUrl = new URL(request.url());
      const contentType = String(response.headers["content-type"] ?? "");
      if (assetUrl.origin === start.origin && (/javascript|ecmascript/i.test(contentType) || /\.m?js(?:$|\?)/i.test(assetUrl.pathname))) {
        const findings = inspectPublicSource(response.body.toString("utf8"), request.url());
        scriptSecurity.checks.push(...findings.checks.filter((check) => check.checkId !== "security.mixed_content"));
        scriptSecurity.issues.push(...findings.issues.filter((issue) => issue.checkId !== "security.mixed_content"));
      }
      const headers: Record<string, string> = {};
      for (const [name, value] of Object.entries(response.headers)) {
        if (unsafeHeaders.has(name.toLowerCase()) || value === undefined || Array.isArray(value)) continue;
        headers[name] = value;
      }
      await route.fulfill({ status: response.status, headers, body: response.body, contentType: String(response.headers["content-type"] ?? "application/octet-stream") });
    } catch (error) {
      pushBounded(result.networkFailures, `${publicUrl(request.url())}: ${safeErrorReason(error)}`);
      await route.abort(error instanceof UnsafeDestinationError ? "blockedbyclient" : "failed").catch(() => undefined);
    }
  });
}

async function scanPage(page: Page, requestedUrl: string, options: BrowserScanOptions, result: BrowserScanResult, screenshotBudget: { remaining: number }, capturedHeaders?: HeaderMap): Promise<{ page: PageCapture; issues: BrowserIssue[]; links: string[]; html: boolean }> {
  const issues: BrowserIssue[] = [];
  const localConsole: string[] = [];
  const localNetwork: string[] = [];
  let statusCode: number | undefined;
  page.setDefaultTimeout(options.timeoutMs);
  page.on("console", (message) => {
    if (message.type() === "error" || message.type() === "warning") {
      const line = `${message.type()}: ${redactOutput(message.text()).slice(0, 500)}`;
      localConsole.push(line); pushBounded(result.consoleEvents, `${publicUrl(requestedUrl)}: ${line}`);
    }
  });
  page.on("pageerror", (error) => { const line = `pageerror: ${error.name}: ${redactOutput(error.message).slice(0, 400)}`; localConsole.push(line); pushBounded(result.consoleEvents, `${publicUrl(requestedUrl)}: ${line}`); });
  page.on("requestfailed", (request) => { const line = `${request.method()} ${publicUrl(request.url())}: ${request.failure()?.errorText ?? "request failed"}`; localNetwork.push(line); pushBounded(result.networkFailures, line); });
  page.on("response", (response) => { if (response.status() >= 400) { const line = `HTTP ${response.status()} ${publicUrl(response.url())}`; localNetwork.push(line); pushBounded(result.networkFailures, line); } });

  const response = await page.goto(requestedUrl, { waitUntil: "domcontentloaded", timeout: options.timeoutMs });
  statusCode = response?.status();
  await page.waitForTimeout(250);
  const contentType = response?.headers()["content-type"] ?? "";
  const headers = capturedHeaders ?? (response ? await response.allHeaders() : {});
  const html = contentType.includes("text/html") || contentType.includes("application/xhtml+xml");
  const actualUrl = publicUrl(page.url());
  const title = await page.title().catch(() => "");
  const checks: BrowserCheckResult[] = [{ checkId: "page.http_status", status: statusCode !== undefined && statusCode < 400 ? "pass" : "fail", evidence: statusCode === undefined ? "No HTTP response was captured." : `HTTP ${statusCode}.` }];
  const security = inspectSecurityHeaders(requestedUrl, headers);
  checks.push(...security.checks);
  issues.push(...security.issues.map((item) => ({ ...item, pageUrl: actualUrl })));
  const issuesForPage: BrowserIssue[] = [];
  if (!html) return { page: { url: actualUrl, ...(statusCode === undefined ? {} : { statusCode }), checkResults: checks }, issues, links: [], html: false };

  for (const width of widths) {
    await page.setViewportSize({ width, height: 900 });
    await page.waitForTimeout(50);
    const layout = await inspectLayout(page);
    checks.push(...layout.checks.map((check) => ({ ...check, viewport: width })));
    for (const finding of layout.findings) issuesForPage.push({ ...finding, pageUrl: actualUrl, viewport: width });
    await highlightFindings(page, layout.findings);
    try {
      for (const kind of ["viewport", "full_page"] as const) {
        if (screenshotBudget.remaining <= 0) continue;
        const bytes = await page.screenshot({ fullPage: kind === "full_page", animations: "disabled", caret: "hide", timeout: Math.max(5000, options.timeoutMs) });
        if (bytes.length > screenshotBudget.remaining) continue;
        screenshotBudget.remaining -= bytes.length;
        result.screenshots.push({ pageUrl: actualUrl, viewport: width, kind, bytes });
      }
    } finally { await page.evaluate(() => document.querySelectorAll("[data-bug-meter-highlight]").forEach((element) => element.remove())); }
  }
  for (const width of [390, 1440]) {
    if (options.signal?.aborted) break;
    await page.setViewportSize({ width, height: width === 390 ? 844 : 900 });
    checks.push(...await runAxe(page, width, actualUrl, issuesForPage));
  }
  const links = await page.locator("a[href]").evaluateAll((anchors) => anchors.map((anchor) => (anchor as HTMLAnchorElement).href).slice(0, 300));
  const htmlSource = await page.content().catch(() => "");
  const sourceSecurity = inspectPublicSource(htmlSource, actualUrl);
  checks.push(...sourceSecurity.checks);
  issues.push(...sourceSecurity.issues.map((item) => ({ ...item, pageUrl: actualUrl })));
  if (localConsole.length > 0) checks.push({ checkId: "browser.console_errors", status: "warn", evidence: `${localConsole.length} console error or warning message(s) were recorded.` });
  else checks.push({ checkId: "browser.console_errors", status: "pass", evidence: "No console error or warning messages were recorded." });
  if (localNetwork.length > 0) checks.push({ checkId: "browser.network_failures", status: "warn", evidence: `${localNetwork.length} failed or HTTP error request(s) were recorded.` });
  else checks.push({ checkId: "browser.network_failures", status: "pass", evidence: "No failed or HTTP error requests were recorded." });
  issues.push(...issuesForPage);
  return { page: { url: actualUrl, ...(statusCode === undefined ? {} : { statusCode }), ...(title ? { title: title.slice(0, 300) } : {}), checkResults: checks }, issues, links, html };
}

async function runAxe(page: Page, viewport: number, pageUrl: string, issues: BrowserIssue[]): Promise<BrowserCheckResult[]> {
  try {
    const results = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22a", "wcag22aa"]).analyze();
    const checks: BrowserCheckResult[] = [];
    for (const rule of results.passes) checks.push({ checkId: `accessibility.axe.${rule.id}`, status: "pass", evidence: rule.help, viewport });
    for (const violation of results.violations) {
      checks.push({ checkId: `accessibility.axe.${violation.id}`, status: "fail", evidence: `${violation.nodes.length} affected element(s): ${violation.help}`, viewport });
      for (const node of violation.nodes.slice(0, 20)) {
        const selector = axeSelector(node.target as unknown as string | string[] | string[][]);
        let boundingBox: BrowserIssue["boundingBox"];
        if (selector) {
          try { boundingBox = (await page.locator(selector).first().boundingBox({ timeout: 500 })) ?? undefined; } catch { /* A complex or stale axe target may not map to a Playwright selector. */ }
        }
        const severity = violation.impact === "critical" ? "critical" : violation.impact === "serious" ? "high" : violation.impact === "moderate" ? "medium" : "low";
        issues.push({ checkId: `accessibility.axe.${violation.id}`, category: "accessibility", severity, confidence: "likely", pageUrl, viewport, ...(selector ? { selector } : {}), ...(boundingBox ? { boundingBox } : {}), evidence: redactOutput(`${node.html} ${node.failureSummary ?? violation.help}`).slice(0, 800), explanation: violation.description || violation.help, recommendedFix: `Review the ${violation.help.toLowerCase()} guidance and update the affected element.`, fixPrompt: `Fix accessibility rule ${violation.id} for ${selector ?? "the affected element"}: ${violation.help}.` });
      }
    }
    if (results.incomplete.length > 0) checks.push({ checkId: "accessibility.axe.manual_review", status: "not_verified", reason: `${results.incomplete.length} axe rule(s) need manual review.`, details: results.incomplete.slice(0, 20).map((item) => `${item.id}: ${item.help}`), viewport });
    return checks;
  } catch {
    return [{ checkId: "accessibility.axe", status: "not_verified", reason: "Automated accessibility analysis could not complete for this page.", viewport }];
  }
}
function axeSelector(target: string | string[] | string[][]): string | undefined {
  const candidate = Array.isArray(target) ? target.flat(Infinity)[0] : target;
  return typeof candidate === "string" && candidate.length <= 500 ? candidate : undefined;
}

type LayoutFinding = Omit<BrowserIssue, "pageUrl" | "viewport">;
async function highlightFindings(page: Page, findings: LayoutFinding[]): Promise<void> {
  const boxes = findings.flatMap((finding) => finding.boundingBox && finding.boundingBox.width > 0 && finding.boundingBox.height > 0 ? [finding.boundingBox] : []);
  await page.evaluate((items) => {
    for (const box of items) {
      const outline = document.createElement("div");
      outline.dataset.bugMeterHighlight = "true";
      outline.setAttribute("aria-hidden", "true");
      Object.assign(outline.style, { position: "absolute", zIndex: "2147483647", pointerEvents: "none", left: `${box.x + window.scrollX}px`, top: `${box.y + window.scrollY}px`, width: `${Math.max(2, box.width)}px`, height: `${Math.max(2, box.height)}px`, border: "3px solid #d92d20", background: "rgba(217,45,32,0.08)", boxSizing: "border-box" });
      document.documentElement.append(outline);
    }
  }, boxes);
}
async function inspectLayout(page: Page): Promise<{ checks: BrowserCheckResult[]; findings: LayoutFinding[] }> {
  const data = await page.evaluate(() => {
    const findings: Array<{ kind: string; selector: string; text: string; x: number; y: number; width: number; height: number }> = [];
    const root = document.documentElement;
    const body = document.body;
    const viewportWidth = window.innerWidth;
    const viewportHeight = window.innerHeight;
    if (root.scrollWidth > viewportWidth + 1) findings.push({ kind: "horizontal_overflow", selector: "html", text: `Document width ${root.scrollWidth}px exceeds viewport ${viewportWidth}px.`, x: 0, y: 0, width: root.scrollWidth, height: viewportHeight });
    if (!document.querySelector('meta[name="viewport"]')) findings.push({ kind: "missing_viewport_meta", selector: "head", text: "The page has no viewport meta tag.", x: 0, y: 0, width: viewportWidth, height: 0 });
    const ids = [...document.querySelectorAll("[id]")].map((element) => element.id);
    const duplicate = ids.find((id, index) => ids.indexOf(id) !== index);
    if (duplicate) findings.push({ kind: "duplicate_id", selector: `#${CSS.escape(duplicate)}`, text: `ID ${duplicate} appears more than once.`, x: 0, y: 0, width: 0, height: 0 });
    const elements = [...document.querySelectorAll("body *")].slice(0, 2500);
    for (const element of elements) {
      if (findings.length >= 80) break;
      const style = getComputedStyle(element);
      if (style.display === "none" || style.visibility === "hidden" || style.position === "fixed" && style.opacity === "0") continue;
      const rect = element.getBoundingClientRect();
      const tag = element.tagName.toLowerCase();
      const classes = [...element.classList].slice(0, 2).map((name) => `.${CSS.escape(name)}`).join("");
      const selector = element.id ? `#${CSS.escape(element.id)}` : `${tag}${classes}`;
      if (rect.width > 0 && rect.height > 0 && (rect.left < -1 || rect.right > viewportWidth + 1 || rect.top < -viewportHeight || rect.bottom > viewportHeight * 12)) findings.push({ kind: "outside_viewport", selector, text: `Element bounds extend outside or far beyond the viewport (${Math.round(rect.left)}, ${Math.round(rect.top)}, ${Math.round(rect.width)}, ${Math.round(rect.height)}).`, x: rect.x, y: rect.y, width: rect.width, height: rect.height });
      const isTextBox = ["p", "span", "h1", "h2", "h3", "label", "button", "a"].includes(element.tagName.toLowerCase());
      if (isTextBox && element.scrollWidth > element.clientWidth + 2 && style.overflowX !== "auto" && style.overflowX !== "scroll") findings.push({ kind: "text_overflow", selector, text: `Text content overflows its ${element.clientWidth}px container.`, x: rect.x, y: rect.y, width: rect.width, height: rect.height });
      if (["button", "a", "input", "select", "textarea"].includes(element.tagName.toLowerCase()) && rect.width > 0 && rect.height > 0 && rect.width < 44 && rect.height < 44) findings.push({ kind: "small_tap_target", selector, text: `Interactive target is ${Math.round(rect.width)}×${Math.round(rect.height)}px.`, x: rect.x, y: rect.y, width: rect.width, height: rect.height });
      if (element.tagName.toLowerCase() === "img") {
        const image = element as HTMLImageElement;
        if (image.complete && image.naturalWidth === 0) findings.push({ kind: "broken_image", selector, text: "Image did not load successfully.", x: rect.x, y: rect.y, width: rect.width, height: rect.height });
        if (image.naturalWidth > 0 && rect.width > 0 && rect.height > 0) {
          const sourceRatio = image.naturalWidth / image.naturalHeight;
          const boxRatio = rect.width / rect.height;
          if (Math.abs(sourceRatio - boxRatio) > 0.35 && style.objectFit === "fill") findings.push({ kind: "distorted_image", selector, text: "Image proportions differ from its displayed box.", x: rect.x, y: rect.y, width: rect.width, height: rect.height });
        }
      }
    }
    const fixed = [...document.querySelectorAll("body *")].filter((element) => ["fixed", "sticky"].includes(getComputedStyle(element).position));
    for (const element of fixed.slice(0, 40)) {
      const rect = element.getBoundingClientRect();
      if (rect.width < 1 || rect.height < 1) continue;
      const coversContent = [...document.querySelectorAll("main, article, section, form, h1, h2")].some((content) => {
        if (content === element || element.contains(content) || content.contains(element)) return false;
        const target = content.getBoundingClientRect();
        const overlapX = Math.max(0, Math.min(rect.right, target.right) - Math.max(rect.left, target.left));
        const overlapY = Math.max(0, Math.min(rect.bottom, target.bottom) - Math.max(rect.top, target.top));
        return overlapX > 12 && overlapY > 12 && overlapX * overlapY > target.width * target.height * 0.25;
      });
      const tag = element.tagName.toLowerCase();
      const classes = [...element.classList].slice(0, 2).map((name) => `.${CSS.escape(name)}`).join("");
      const selector = element.id ? `#${CSS.escape(element.id)}` : `${tag}${classes}`;
      if (coversContent) findings.push({ kind: "sticky_covering_content", selector, text: "A fixed or sticky element covers a large part of page content.", x: rect.x, y: rect.y, width: rect.width, height: rect.height });
    }
    const interactive = [...document.querySelectorAll("a[href], button, input, select, textarea, [role=button]")].filter((element) => {
      const style = getComputedStyle(element);
      const rect = element.getBoundingClientRect();
      return style.display !== "none" && style.visibility !== "hidden" && rect.width > 0 && rect.height > 0;
    }).slice(0, 250);
    for (let left = 0; left < interactive.length && findings.length < 80; left += 1) {
      const first = interactive[left];
      if (!first) continue;
      const a = first.getBoundingClientRect();
      for (let right = left + 1; right < interactive.length && findings.length < 80; right += 1) {
        const second = interactive[right];
        if (!second || first.contains(second) || second.contains(first)) continue;
        const b = second.getBoundingClientRect();
        const overlapWidth = Math.max(0, Math.min(a.right, b.right) - Math.max(a.left, b.left));
        const overlapHeight = Math.max(0, Math.min(a.bottom, b.bottom) - Math.max(a.top, b.top));
        const smallerArea = Math.min(a.width * a.height, b.width * b.height);
        const tag = first.tagName.toLowerCase();
        const classes = [...first.classList].slice(0, 2).map((name) => `.${CSS.escape(name)}`).join("");
        const selector = first.id ? `#${CSS.escape(first.id)}` : `${tag}${classes}`;
        if (smallerArea > 0 && overlapWidth * overlapHeight / smallerArea > 0.5) findings.push({ kind: "interactive_overlap", selector, text: "Two interactive controls overlap substantially.", x: a.x, y: a.y, width: a.width, height: a.height });
      }
    }
    return { findings };
  });

  const counts = new Map<string, number>();
  for (const finding of data.findings) counts.set(finding.kind, (counts.get(finding.kind) ?? 0) + 1);
  const checks: BrowserCheckResult[] = [...counts.entries()].map(([kind, count]) => ({ checkId: `ui.${kind}`, status: kind === "small_tap_target" ? "warn" : "fail", evidence: `${count} element(s) matched this layout check.` }));
  if (!checks.some((item) => item.checkId === "ui.horizontal_overflow")) checks.push({ checkId: "ui.horizontal_overflow", status: "pass", evidence: "No horizontal document overflow was detected at this viewport." });
  if (!checks.some((item) => item.checkId === "ui.missing_viewport_meta")) checks.push({ checkId: "ui.missing_viewport_meta", status: "pass", evidence: "Viewport meta tag is present." });
  const findings: LayoutFinding[] = data.findings.map((finding) => ({
    checkId: `ui.${finding.kind}`, category: "ui_ux", severity: finding.kind === "horizontal_overflow" || finding.kind === "sticky_covering_content" ? "medium" : finding.kind === "outside_viewport" ? "medium" : "low",
    confidence: ["horizontal_overflow", "missing_viewport_meta", "duplicate_id", "broken_image"].includes(finding.kind) ? "confirmed" : "heuristic",
    selector: finding.selector, boundingBox: { x: finding.x, y: finding.y, width: finding.width, height: finding.height }, evidence: finding.text,
    explanation: explanationFor(finding.kind), recommendedFix: fixFor(finding.kind), fixPrompt: `Fix ${finding.kind.replaceAll("_", " ")} for the element ${finding.selector}, then check the page at this viewport again.`,
  }));
  return { checks, findings };
}

function explanationFor(kind: string): string {
  const descriptions: Record<string, string> = {
    horizontal_overflow: "Part of the page can extend beyond the visible screen and force sideways scrolling.",
    missing_viewport_meta: "Without a viewport declaration, mobile browsers may scale the page as if it were a desktop layout.",
    duplicate_id: "IDs should identify one element so browser navigation and assistive technology can target the right control.",
    outside_viewport: "An element extends beyond or unusually far from the visible page area.",
    text_overflow: "Text extends beyond its container and may be clipped or overlap nearby content.",
    small_tap_target: "A small control can be difficult to activate on a touch screen.",
    broken_image: "The image element did not load an image.", distorted_image: "The image may be stretched out of its original proportions.",
    sticky_covering_content: "A fixed or sticky element appears to cover important page content.",
    interactive_overlap: "Two interactive controls overlap substantially.",
  };
  return descriptions[kind] ?? "The page layout may need a closer review.";
}
function fixFor(kind: string): string {
  const fixes: Record<string, string> = {
    horizontal_overflow: "Find the child element wider than the viewport and make its layout responsive.",
    missing_viewport_meta: "Add a viewport meta declaration with width=device-width and an initial scale of 1.",
    duplicate_id: "Give each element a unique ID and update labels or references to match.",
    outside_viewport: "Review the element's positioning and dimensions at this screen width.",
    text_overflow: "Allow text to wrap or adjust the container width and overflow rules.",
    small_tap_target: "Increase the interactive area or add padding so it is easier to tap.",
    broken_image: "Check that the image source is valid and the asset is available.", distorted_image: "Preserve the image aspect ratio with suitable width, height, and object-fit styles.",
    sticky_covering_content: "Adjust the sticky element's size, offset, or stacking so it does not cover page content.",
    interactive_overlap: "Adjust spacing or positioning so each interactive control has a clear, separate hit area.",
  };
  return fixes[kind] ?? "Review the element and adjust the page layout.";
}

function inspectSecurityHeaders(requestedUrl: string, headers: HeaderMap): { checks: BrowserCheckResult[]; issues: Omit<BrowserIssue, "pageUrl">[] } {
  const secure = new URL(requestedUrl).protocol === "https:";
  const header = (name: string) => { const value = headers[name]; return Array.isArray(value) ? value.join(", ") : value ?? ""; };
  const checks: BrowserCheckResult[] = [];
  const issues: Omit<BrowserIssue, "pageUrl">[] = [];
  const check = (id: string, passed: boolean | null, evidence: string, severity: "high" | "medium" | "low") => {
    const status = passed === null ? "not_applicable" : passed ? "pass" : "warn";
    checks.push({ checkId: id, status, evidence });
    if (passed === false) issues.push({ checkId: id, category: "security", severity, confidence: "confirmed", evidence, explanation: "This response is missing a recommended browser security control.", recommendedFix: `Configure the ${id.replace("security.", "").replaceAll("_", " ")} response header for this site.`, fixPrompt: `Add and validate the ${id.replace("security.", "").replaceAll("_", " ")} response header.` });
  };
  checks.push({ checkId: "security.https", status: secure ? "pass" : "fail", evidence: secure ? "The page uses HTTPS." : "The page was served over HTTP." });
  if (!secure) issues.push({ checkId: "security.https", category: "security", severity: "high", confidence: "confirmed", evidence: "The page was served over HTTP.", explanation: "HTTP does not protect page traffic from interception or modification in transit.", recommendedFix: "Serve the website over HTTPS and redirect HTTP requests to HTTPS.", fixPrompt: "Enable HTTPS for the site and redirect HTTP visitors to the HTTPS URL." });
  check("security.csp", Boolean(header("content-security-policy")), "Content-Security-Policy is " + (header("content-security-policy") ? "present." : "missing."), "high");
  check("security.x_content_type_options", /\bnosniff\b/i.test(header("x-content-type-options")), "X-Content-Type-Options is " + (header("x-content-type-options") || "missing."), "medium");
  check("security.referrer_policy", /^(no-referrer|same-origin|strict-origin|strict-origin-when-cross-origin|no-referrer-when-downgrade)$/i.test(header("referrer-policy")), "Referrer-Policy is " + (header("referrer-policy") || "missing or permissive."), "low");
  check("security.permissions_policy", Boolean(header("permissions-policy")), "Permissions-Policy is " + (header("permissions-policy") ? "present." : "missing."), "low");
  check("security.hsts", secure ? Boolean(header("strict-transport-security")) : null, secure ? `Strict-Transport-Security is ${header("strict-transport-security") || "missing."}` : "HSTS is not applicable to an HTTP response.", "medium");
  const cookies = headers["set-cookie"];
  if (!cookies) checks.push({ checkId: "security.cookie_flags", status: "not_applicable", evidence: "No Set-Cookie header was observed on the top-level response." });
  else {
    const list = Array.isArray(cookies) ? cookies : [cookies];
    const unsafeCount = list.filter((cookie) => !/;\s*secure(?:;|$)/i.test(cookie) || !/;\s*httponly(?:;|$)/i.test(cookie) || !/;\s*samesite=(strict|lax|none)(?:;|$)/i.test(cookie)).length;
    checks.push({ checkId: "security.cookie_flags", status: unsafeCount ? "warn" : "pass", evidence: `${list.length} cookie(s) observed; ${unsafeCount} lack one or more recommended flags. Cookie values were not stored.` });
    if (unsafeCount) issues.push({ checkId: "security.cookie_flags", category: "security", severity: "medium", confidence: "confirmed", evidence: `${unsafeCount} observed cookie(s) lack recommended flags. Values were masked.`, explanation: "Cookies without suitable flags may be exposed to scripts or sent in unintended contexts.", recommendedFix: "Set Secure, HttpOnly and an appropriate SameSite value on sensitive cookies.", fixPrompt: "Set Secure, HttpOnly and an appropriate SameSite value on sensitive cookies." });
  }
  const disclosure = [headers.server, headers["x-powered-by"]].flatMap((value) => value ? (Array.isArray(value) ? value : [value]) : []);
  const leaksVersion = disclosure.some((value) => /\b\d+(?:\.\d+){1,3}\b/.test(value));
  check("security.server_disclosure", !leaksVersion, leaksVersion ? "A server header exposes a product version." : disclosure.length ? "A server product header is present without a detected version." : "No Server or X-Powered-By header was observed.", "low");
  return { checks, issues };
}

function inspectPublicSource(source: string, pageUrl: string): { checks: BrowserCheckResult[]; issues: Omit<BrowserIssue, "pageUrl">[] } {
  const mapReference = /(?:\/\/[#@]\s*sourceMappingURL=|\/\*#\s*sourceMappingURL=)[^\s*]+/i.test(source);
  const secretPattern = /\b(?:AKIA[0-9A-Z]{16}|sk_live_[A-Za-z0-9]{16,}|gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,})\b|-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/;
  const secretFound = secretPattern.test(source);
  const mixedContent = new URL(pageUrl).protocol === "https:" && /(?:src|href)\s*=\s*["']http:\/\//i.test(source);
  const checks: BrowserCheckResult[] = [
    { checkId: "security.source_maps", status: mapReference ? "warn" : "pass", evidence: mapReference ? "A public source map reference was found in page source; map contents were not fetched." : "No source map reference was found in the inspected page source." },
    { checkId: "security.exposed_secret", status: secretFound ? "fail" : "pass", evidence: secretFound ? "A credential-shaped value was found in public page source; the value was masked." : "No supported credential pattern was found in inspected page source." },
    { checkId: "security.mixed_content", status: mixedContent ? "fail" : "pass", evidence: mixedContent ? "An HTTP resource reference was found on an HTTPS page." : "No HTTP resource reference was found in inspected page source." },
  ];
  const issues: Omit<BrowserIssue, "pageUrl">[] = [];
  if (mapReference) issues.push({ checkId: "security.source_maps", category: "security", severity: "low", confidence: "confirmed", evidence: "A public source map reference was found in page source. The map was not fetched.", explanation: "A source map can disclose original source code when the referenced file is public.", recommendedFix: "Remove the public source map reference or restrict access to source map files.", fixPrompt: "Remove or restrict the source map reference in the public production build." });
  if (secretFound) issues.push({ checkId: "security.exposed_secret", category: "security", severity: "critical", confidence: "likely", evidence: "A supported credential-shaped pattern was found in public source; the matched value was masked.", explanation: "A credential-shaped value in a public page may expose an account or service credential.", recommendedFix: "Revoke and rotate the exposed credential, remove it from public assets, and review access logs.", fixPrompt: "Rotate the credential found in public source, remove it from frontend assets, and review any use of it." });
  if (mixedContent) issues.push({ checkId: "security.mixed_content", category: "security", severity: "medium", confidence: "confirmed", evidence: "An HTTP resource reference was found in the inspected HTTPS page source.", explanation: "HTTP assets can be intercepted and may be blocked by browsers on an HTTPS page.", recommendedFix: "Change resource URLs to HTTPS or serve the assets from the HTTPS origin.", fixPrompt: "Replace HTTP resource links on the HTTPS page with secure HTTPS URLs." });
  return { checks, issues };
}

async function probeSensitivePaths(startUrl: string, options: BrowserScanOptions, budget: { remaining: number; bytes: number }): Promise<{ exposed: Array<{ url: string; evidence: string }>; completed: number; total: number }> {
  const paths = ["/.env", "/.git/config", "/.env.backup", "/config.php.bak", "/backup.sql", "/backup/", "/debug.log", "/debug", "/admin"];
  const exposed: Array<{ url: string; evidence: string }> = [];
  let completed = 0;
  const start = new URL(startUrl);
  for (const path of paths) {
    if (options.signal?.aborted || budget.remaining <= 0) break;
    try {
      const url = new URL(path, start).toString();
      const response = await budgetedGet(url, options, budget, Math.min(64_000, options.maxResourceBytes), 0);
      completed += 1;
      const text = response.body.toString("utf8");
      const validEnv = path.startsWith("/.env") && /(?:^|\n)\s*[A-Z][A-Z0-9_]{1,50}\s*=\s*[^\r\n]+/m.test(text);
      const validGit = path === "/.git/config" && /^\s*\[(?:core|remote\s+"[^\"]+")\]/m.test(text);
      const validBackup = /(?:CREATE TABLE|INSERT INTO|-- MySQL dump|SQLite format 3|<?php\s*\$[A-Za-z_])/i.test(text);
      const validDirectory = /<title>\s*index of\s+[^<]*<\/title>/i.test(text) && /<a\s+href=/i.test(text);
      const validDebug = path === "/debug" && (/(?:"debug"\s*:\s*true|"stack"\s*:\s*"|exception\s+traceback|debug toolbar)/i.test(text));
      const validAdmin = path === "/admin" && /<title>[^<]*admin[^<]*<\/title>/i.test(text) && /<form\b/i.test(text);
      if (response.status >= 200 && response.status < 300 && (validEnv || validGit || validBackup || validDirectory || validDebug || validAdmin)) exposed.push({ url: publicUrl(url), evidence: `${path} returned content matching a sensitive configuration, backup, directory-listing or administrative/debug signature; response values were not stored.` });
    } catch { /* Probe failures do not confirm exposure. */ }
  }
  return { exposed, completed, total: paths.length };
}

export function parseRobotsRules(text: string): Array<{ type: "allow" | "disallow"; path: string }> {
  const rules: Array<{ type: "allow" | "disallow"; path: string }> = [];
  let applies = false;
  let groupHasRules = false;
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.split("#", 1)[0]?.trim();
    if (!line) continue;
    const colon = line.indexOf(":");
    if (colon < 0) continue;
    const key = line.slice(0, colon).trim().toLowerCase();
    const value = line.slice(colon + 1).trim();
    if (key === "user-agent") {
      if (groupHasRules) { applies = false; groupHasRules = false; }
      if (value === "*") applies = true;
      continue;
    }
    if ((key === "allow" || key === "disallow") && applies) {
      groupHasRules = true;
      if (value) rules.push({ type: key, path: value });
    }
  }
  return rules;
}


async function getRobotsRules(startUrl: string, options: BrowserScanOptions, budget: { remaining: number; bytes: number }): Promise<Array<{ type: "allow" | "disallow"; path: string }>> {
  try {
    const robotsUrl = new URL("/robots.txt", startUrl).toString();
    const response = await budgetedGet(robotsUrl, options, budget, Math.min(100_000, options.maxResourceBytes), 2);
    if (response.status < 200 || response.status >= 300) return [];
    return parseRobotsRules(response.body.toString("utf8"));
  } catch { return []; }
}
async function budgetedGet(url: string, options: BrowserScanOptions, budget: { remaining: number; bytes: number }, maxBytes: number, maxRedirects = 3) {
  if (budget.remaining <= 0 || budget.bytes <= 0) throw new Error("scan resource budget exhausted");
  const reservedBytes = Math.min(maxBytes, budget.bytes);
  budget.remaining -= 1;
  budget.bytes -= reservedBytes;
  const response = await safeGet(url, { ...(options.allowLocalTargets ? { allowLocalTargets: true } : {}), maxBytes: reservedBytes, maxRedirects, timeoutMs: options.timeoutMs, ...(options.signal ? { signal: options.signal } : {}) });
  budget.bytes += Math.max(0, reservedBytes - response.body.length);
  return response;
}
function isDisallowed(raw: string, start: URL, rules: Array<{ type: "allow" | "disallow"; path: string }>): boolean {
  const url = new URL(raw);
  if (url.hostname !== start.hostname || url.protocol !== start.protocol) return true;
  const target = `${url.pathname}${url.search}`;
  const matches = rules.filter((rule) => robotsPathMatches(target, rule.path)).sort((a, b) => b.path.replaceAll("*", "").replace(/\$$/, "").length - a.path.replaceAll("*", "").replace(/\$$/, "").length || (a.type === "allow" ? -1 : 1));
  return matches[0]?.type === "disallow";
}
export function robotsPathMatches(target: string, path: string): boolean {
  const anchored = path.endsWith("$");
  const body = anchored ? path.slice(0, -1) : path;
  const expression = body.replace(/[.+?^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*");
  return new RegExp(`^${expression}${anchored ? "$" : ""}`).test(target);
}
function normalizeCrawlUrl(raw: string, start: URL): string | null {
  try {
    const url = new URL(raw, start);
    url.hash = "";
    if ((url.protocol !== "http:" && url.protocol !== "https:") || url.hostname !== start.hostname || url.protocol !== start.protocol) return null;
    return url.toString();
  } catch { return null; }
}
function normalizeAnyHttpUrl(raw: string, start: URL): string | null {
  try {
    const url = new URL(raw, start);
    url.hash = "";
    return url.protocol === "http:" || url.protocol === "https:" ? url.toString() : null;
  } catch { return null; }
}
function publicUrl(raw: string): string {
  try { const url = new URL(raw); url.search = ""; url.hash = ""; return url.toString(); } catch { return "[invalid URL]"; }
}
function safeErrorReason(error: unknown): string {
  return error instanceof UnsafeDestinationError ? `destination rejected (${error.reason})` : error instanceof Error && error.name === "TimeoutError" ? "request timed out" : "request failed";
}
function redactOutput(value: string): string {
  return value
    .replace(/\b(bearer\s+)[a-z0-9._~+/-]+=*/gi, "$1[masked]")
    .replace(/\b(sk|ghp|github_pat)_[a-z0-9_]{12,}\b/gi, "$1_[masked]")
    .replace(/((?:api[_-]?key|token|secret|password)\s*[:=]\s*)[^\s,;]+/gi, "$1[masked]");
}
function pushBounded(target: string[], value: string): void { if (target.length < maxBrowserOutput) target.push(redactOutput(value).slice(0, 1000)); }
