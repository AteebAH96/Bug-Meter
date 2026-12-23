import { chromium, type BrowserContext, type Page } from "playwright";
import { createPinnedEgressProxy, validatePublicUrl, type SafeUrlOptions } from "@bug-meter/network";
import type { BrowserCheckResult, BrowserIssue } from "./index.js";

export type LoggedInRole = "account_a" | "account_b" | "admin";
export type LoggedInCredential = { role: LoggedInRole; username: string; password: string };
export type LoggedInRecipe = { loginPagePath: string; loginSubmitPath: string; usernameSelector: string; passwordSelector: string; submitSelector: string; accountAPaths: string[]; accountBPaths: string[]; adminPaths: string[]; logoutPath?: string };
export type LoggedInResult = { checks: BrowserCheckResult[]; issues: BrowserIssue[] };
type Options = SafeUrlOptions & { timeoutMs: number; maxConnections: number; maxBytes: number; maxResponseBytes: number; signal?: AbortSignal };

export async function runLoggedInChecks(baseUrl: string, recipe: LoggedInRecipe, credentials: LoggedInCredential[], options: Options): Promise<LoggedInResult> {
  const base = new URL(baseUrl);
  const loginPage = new URL(recipe.loginPagePath, base);
  const loginSubmit = new URL(recipe.loginSubmitPath, base);
  if (loginPage.origin !== base.origin || loginSubmit.origin !== base.origin) throw new Error("test_recipe_origin_invalid");
  const proxy = await createPinnedEgressProxy({ ...(options.allowLocalTargets ? { allowLocalTargets: true } : {}), maxConnections: options.maxConnections, maxBytes: options.maxBytes, maxResponseBytes: options.maxResponseBytes, timeoutMs: options.timeoutMs, allowPostTo: loginSubmit.toString(), allowCookiesFromOrigin: base.origin, maxRequestBytes: 16_384 });
  let browser;
  const result: LoggedInResult = { checks: [], issues: [] };
  try {
    browser = await chromium.launch({ headless: true, proxy: { server: proxy.url, bypass: "<-loopback>" }, args: ["--disable-background-networking", "--disable-component-update", "--disable-default-apps", "--disable-quic", "--no-first-run", "--disable-sync"] });
    const protectedPaths = [...recipe.accountAPaths, ...recipe.accountBPaths];
    if (!protectedPaths.length) result.checks.push({ checkId: "security.auth.anonymous_protection", status: "not_verified", reason: "Map protected pages for both test accounts in the recipe." });
    else {
      const context = await createSafeContext(browser, base, loginSubmit, options);
      try {
        const page = await context.newPage();
        for (const [index, path] of protectedPaths.entries()) {
          const response = await visit(page, path, base, options.timeoutMs);
          const blocked = isDenied(response.status, page.url(), loginPage);
          result.checks.push({ checkId: `security.auth.anonymous_protection.${index + 1}`, status: response.status === null ? "not_verified" : blocked ? "pass" : "fail", evidence: response.status === null ? "The mapped protected page did not return a readable response." : blocked ? "The protected path rejected an anonymous request." : `The protected path returned HTTP ${response.status} without redirecting to the configured login page.` });
          if (response.status !== null && !blocked) result.issues.push(authIssue(`security.auth.anonymous_protection.${index + 1}`, "high", safePath(page.url(), base), "A mapped protected page was accessible without a test account.", "Require a valid server-side session before returning protected page content."));
        }
      } finally { await context.close(); }
    }

    for (const credential of credentials.filter((item) => item.role !== "admin")) {
      const ownPaths = credential.role === "account_a" ? recipe.accountAPaths : recipe.accountBPaths;
      const otherPaths = credential.role === "account_a" ? recipe.accountBPaths : recipe.accountAPaths;
      const context = await createSafeContext(browser, base, loginSubmit, options);
      try {
        const page = await context.newPage();
        let loginPosts = 0;
        page.on("request", (request) => { if (request.method() === "POST" && request.url() === loginSubmit.toString()) loginPosts += 1; });
        let loginError = "";
        try {
          await page.goto(loginPage.toString(), { waitUntil: "domcontentloaded", timeout: options.timeoutMs });
          await page.locator(recipe.usernameSelector).first().fill(credential.username, { timeout: options.timeoutMs });
          await page.locator(recipe.passwordSelector).first().fill(credential.password, { timeout: options.timeoutMs });
          await page.locator(recipe.submitSelector).first().click({ timeout: options.timeoutMs });
          await page.waitForTimeout(350);
        } catch (error) { loginError = error instanceof Error ? error.name : "login flow unavailable"; }
        const cookieResult = await inspectSessionCookies(context, base);
        result.checks.push({ checkId: `security.auth.session_cookie_flags.${credential.role}`, status: cookieResult.status, evidence: cookieResult.evidence });
        if (ownPaths.length === 0) result.checks.push({ checkId: `security.auth.login.${credential.role}`, status: "not_verified", reason: "No owned protected path is mapped for this test account." });
        else {
          let accessible = 0;
          for (const [index, path] of ownPaths.entries()) {
            const response = await visit(page, path, base, options.timeoutMs);
            const success = response.status !== null && response.status >= 200 && response.status < 400 && !isLoginLocation(page.url(), loginPage);
            if (success) accessible += 1;
            result.checks.push({ checkId: `security.auth.owned_access.${credential.role}.${index + 1}`, status: response.status === null ? "not_verified" : success ? "pass" : "fail", evidence: response.status === null ? "The mapped page did not return a readable response." : success ? `The ${credential.role.replace("_", " ")} account accessed its mapped protected page.` : `The mapped protected page was not accessible after login (HTTP ${response.status}).` });
          }
          result.checks.push({ checkId: `security.auth.login.${credential.role}`, status: loginError ? "not_verified" : accessible > 0 ? "pass" : "fail", ...(loginError ? { reason: `The mapped login form could not complete (${loginError}).` } : { evidence: accessible ? `The ${credential.role.replace("_", " ")} account reached ${accessible} mapped protected page(s).` : "No mapped protected page confirmed an authenticated session." }) });
        }
        if (!otherPaths.length) result.checks.push({ checkId: `security.auth.cross_account.${credential.role}`, status: "not_verified", reason: "Map the other test account's protected paths to check isolation." });
        else for (const [index, path] of otherPaths.entries()) {
          const response = await visit(page, path, base, options.timeoutMs);
          const denied = response.status !== null && (response.status === 401 || response.status === 403 || response.status === 404 || isLoginLocation(page.url(), loginPage));
          result.checks.push({ checkId: `security.auth.cross_account.${credential.role}.${index + 1}`, status: response.status === null ? "not_verified" : denied ? "pass" : "fail", evidence: response.status === null ? "The mapped cross-account path did not return a readable response." : denied ? "The test account was denied access to the other account's mapped resource." : `The other account's mapped resource returned HTTP ${response.status} to this test account.` });
          if (response.status !== null && !denied) result.issues.push(authIssue(`security.auth.cross_account.${credential.role}.${index + 1}`, "high", safePath(page.url(), base), "One test account received a successful response from a path mapped to the other test account.", "Enforce record ownership in the server-side query and return 403 or 404 for resources owned by another account."));
        }
        for (const [index, path] of recipe.adminPaths.entries()) {
          const response = await visit(page, path, base, options.timeoutMs);
          const denied = response.status === 401 || response.status === 403 || isLoginLocation(page.url(), loginPage);
          result.checks.push({ checkId: `security.auth.admin_denial.${credential.role}.${index + 1}`, status: response.status === null ? "not_verified" : denied ? "pass" : "fail", evidence: response.status === null ? "The mapped admin path did not return a readable response." : denied ? "A normal test account was denied access to a mapped admin path." : `A normal test account received HTTP ${response.status} from a mapped admin path.` });
          if (response.status !== null && !denied) result.issues.push(authIssue(`security.auth.admin_denial.${credential.role}.${index + 1}`, "critical", safePath(page.url(), base), "A normal test account received a successful response from a mapped admin route.", "Enforce admin authorization on the server for every page and API route."));
        }
        if (recipe.logoutPath && ownPaths[0]) {
          await visit(page, recipe.logoutPath, base, options.timeoutMs);
          const response = await visit(page, ownPaths[0], base, options.timeoutMs);
          const blocked = response.status !== null && isDenied(response.status, page.url(), loginPage);
          result.checks.push({ checkId: `security.auth.logout_invalidation.${credential.role}`, status: response.status === null ? "not_verified" : blocked ? "pass" : "fail", evidence: response.status === null ? "The protected page could not be checked after logout." : blocked ? "The protected page rejected the session after the configured logout route." : "The previous session could still access a protected page after the configured logout route." });
        }
      } finally { await context.close(); }
    }

    const admin = credentials.find((item) => item.role === "admin");
    result.checks.push({ checkId: "security.auth.write_tests", status: "not_verified", reason: "No staging write-test recipe with explicit cleanup steps is configured. No order, coupon, upload, or other data-changing requests were sent." });
    if (!admin || recipe.adminPaths.length === 0) result.checks.push({ checkId: "security.auth.admin_access", status: "not_verified", reason: !admin ? "An admin test account was not configured." : "No admin paths are mapped in the test recipe." });
    else {
      const context = await createSafeContext(browser, base, loginSubmit, options);
      try {
        const page = await context.newPage();
        try {
          await page.goto(loginPage.toString(), { waitUntil: "domcontentloaded", timeout: options.timeoutMs });
          await page.locator(recipe.usernameSelector).first().fill(admin.username, { timeout: options.timeoutMs });
          await page.locator(recipe.passwordSelector).first().fill(admin.password, { timeout: options.timeoutMs });
          await page.locator(recipe.submitSelector).first().click({ timeout: options.timeoutMs });
          await page.waitForTimeout(350);
        } catch { /* The page checks below remain not verified when login cannot complete. */ }
        for (const [index, path] of recipe.adminPaths.entries()) {
          const response = await visit(page, path, base, options.timeoutMs);
          const accessible = response.status !== null && response.status >= 200 && response.status < 400 && !isLoginLocation(page.url(), loginPage);
          result.checks.push({ checkId: `security.auth.admin_access.${index + 1}`, status: response.status === null ? "not_verified" : accessible ? "pass" : "fail", evidence: response.status === null ? "The mapped admin path did not return a readable response." : accessible ? "The configured admin test account accessed a mapped admin path." : `The configured admin account could not access the mapped path (HTTP ${response.status}).` });
        }
      } finally { await context.close(); }
    }
    return result;
  } finally {
    await browser?.close();
    await proxy.close();
  }
}

async function createSafeContext(browser: Awaited<ReturnType<typeof chromium.launch>>, base: URL, loginSubmit: URL, options: Options): Promise<BrowserContext> {
  const context = await browser.newContext({ javaScriptEnabled: true, serviceWorkers: "block", acceptDownloads: false, ignoreHTTPSErrors: false });
  let requests = 0;
  let loginPostCount = 0;
  await context.route("**/*", async (route) => {
    if (options.signal?.aborted || ++requests > 100) { await route.abort("blockedbyclient"); return; }
    const request = route.request();
    try {
      const target = new URL(request.url());
      await validatePublicUrl(target.toString(), options);
      if (request.method() === "GET") { await route.continue(); return; }
      if (request.method() === "POST" && target.origin === base.origin && target.toString() === loginSubmit.toString() && loginPostCount === 0 && Buffer.byteLength(request.postData() ?? "") <= 16_384) {
        const contentType = request.headers()["content-type"] ?? "";
        if (/^(application\/x-www-form-urlencoded|application\/json)(?:;|$)/i.test(contentType)) { loginPostCount += 1; await route.continue(); return; }
      }
      await route.abort("blockedbyclient");
    } catch { await route.abort("blockedbyclient"); }
  });
  return context;
}

async function visit(page: Page, path: string, base: URL, timeoutMs: number): Promise<{ status: number | null }> {
  try { const url = new URL(path, base); if (url.origin !== base.origin) return { status: null }; const response = await page.goto(url.toString(), { waitUntil: "domcontentloaded", timeout: timeoutMs }); return { status: response?.status() ?? null }; }
  catch { return { status: null }; }
}
function isLoginLocation(finalUrl: string, loginPage: URL): boolean { try { return new URL(finalUrl).pathname === loginPage.pathname; } catch { return false; } }
function isDenied(status: number | null, finalUrl: string, loginPage: URL): boolean { return status === 401 || status === 403 || isLoginLocation(finalUrl, loginPage); }
function safePath(raw: string, base: URL): string { try { const url = new URL(raw); if (url.origin !== base.origin) return base.origin; url.search = ""; url.hash = ""; return url.toString(); } catch { return base.origin; } }
async function inspectSessionCookies(context: BrowserContext, base: URL): Promise<{ status: BrowserCheckResult["status"]; evidence: string }> {
  const cookies = (await context.cookies()).filter((cookie) => cookie.domain.replace(/^\./, "") === base.hostname || base.hostname.endsWith(`.${cookie.domain.replace(/^\./, "")}`));
  if (!cookies.length) return { status: "not_verified", evidence: "No cookies were visible after the mapped login attempt." };
  const sessionCookies = cookies.filter((cookie) => cookie.httpOnly);
  if (!sessionCookies.length) return { status: "warn", evidence: `Observed ${cookies.length} cookie(s), but none were HttpOnly. Cookie names and values were not stored.` };
  const secure = sessionCookies.every((cookie) => cookie.secure);
  return { status: secure ? "pass" : "warn", evidence: `${sessionCookies.length} HttpOnly cookie(s) observed; Secure is ${secure ? "set" : "missing on one or more"}. Cookie names and values were not stored.` };
}
function authIssue(checkId: string, severity: "critical" | "high", pageUrl: string, explanation: string, recommendedFix: string): BrowserIssue {
  return { checkId, category: "security", severity, confidence: "likely", pageUrl, evidence: "Response status and redirect behavior confirmed access from the configured test context; response body and account data were not stored.", explanation, recommendedFix, fixPrompt: recommendedFix };
}
