import { createServer, type Server } from "node:http";
import { afterEach, describe, expect, it } from "vitest";
import { parseRobotsRules, robotsPathMatches, scanPublicSite } from "./index.js";

const servers: Server[] = [];
afterEach(async () => { await Promise.all(servers.splice(0).map((server) => new Promise<void>((resolve) => server.close(() => resolve())))); });

describe("public browser scan", () => {
  it("parses wildcard crawl rules with longest-path precedence", () => {
    expect(parseRobotsRules("User-agent: *\nDisallow: /private\nAllow: /private/public\n\nUser-agent: Googlebot\nDisallow: /bot-only")).toEqual([
      { type: "disallow", path: "/private" }, { type: "allow", path: "/private/public" },
    ]);
    expect(robotsPathMatches("/assets/app.js", "/assets/*.js")).toBe(true);
    expect(robotsPathMatches("/assets/app.js.map", "/assets/*.js$")).toBe(false);
  });

  it("routes public requests through safe GET-only fetches and captures annotated responsive screenshots", async () => {
    let postRequests = 0;
    const server = createServer((request, response) => {
      if (request.method !== "GET") postRequests += 1;
      if (request.url === "/robots.txt") { response.writeHead(200, { "content-type": "text/plain" }); response.end("User-agent: *\nDisallow: /private"); return; }
      response.writeHead(200, { "content-type": "text/html; charset=utf-8" });
      response.end(`<!doctype html><html><head><meta name="viewport" content="width=device-width, initial-scale=1"><title>Fixture</title><style>body{margin:0}main{width:1200px;height:900px}button{width:100px;height:30px}</style></head><body><main><h1>Fixture</h1><button id="action">Action</button><a href="/private">Private link</a></main><script>fetch('/', {method:'POST'}).catch(()=>{});</script></body></html>`);
    });
    servers.push(server);
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const address = server.address();
    if (!address || typeof address === "string") throw new Error("browser fixture failed to bind");
    const output = await scanPublicSite(`http://127.0.0.1:${address.port}/`, { allowLocalTargets: true, maxPages: 2, maxNetworkRequests: 30, maxResourceBytes: 128_000, maxTotalBytes: 1_000_000, maxScreenshotBytes: 5_000_000, timeoutMs: 10_000 });
    expect(output.pages).toHaveLength(1);
    expect(output.screenshots).toHaveLength(8);
    expect(output.issues.some((issue) => issue.checkId === "ui.horizontal_overflow")).toBe(true);
    expect(output.pages[0]?.checkResults.some((check) => check.checkId === "browser.network_failures")).toBe(true);
    expect(output.pages[0]?.checkResults.some((check) => check.checkId.startsWith("accessibility.axe."))).toBe(true);
    expect(output.issues.some((issue) => issue.checkId === "accessibility.axe.html-has-lang")).toBe(true);
    expect(postRequests).toBe(0);
  }, 120_000);

  it("checks public security headers and leaves sensitive path probes unverified in passive scans", async () => {
    const server = createServer((_request, response) => {
      if (_request.url === "/robots.txt") { response.writeHead(404); response.end(); return; }
      if (_request.url === "/app.js") { response.writeHead(200, { "content-type": "application/javascript" }); response.end('const publicKey = "sk_live_1234567890abcdefghijklmnop";'); return; }
      response.writeHead(200, { "content-type": "text/html; charset=utf-8", "content-security-policy": "default-src 'self'", "x-content-type-options": "nosniff", "referrer-policy": "strict-origin-when-cross-origin", "permissions-policy": "camera=()", "set-cookie": "session=private; Secure; HttpOnly; SameSite=Lax" });
      response.end("<!doctype html><html lang='en'><head><meta name='viewport' content='width=device-width, initial-scale=1'><title>Secure Fixture</title><script src='/app.js'></script></head><body><main><h1>Secure Fixture</h1></main></body></html>");
    });
    servers.push(server);
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const address = server.address();
    if (!address || typeof address === "string") throw new Error("browser fixture failed to bind");
    const output = await scanPublicSite(`http://127.0.0.1:${address.port}/`, { allowLocalTargets: true, maxPages: 1, maxNetworkRequests: 30, maxResourceBytes: 128_000, maxTotalBytes: 1_000_000, maxScreenshotBytes: 0, timeoutMs: 10_000 });
    const checks = output.pages[0]?.checkResults ?? [];
    expect(checks.find((check) => check.checkId === "security.https")?.status).toBe("fail");
    expect(checks.find((check) => check.checkId === "security.csp")?.status).toBe("pass");
    expect(checks.find((check) => check.checkId === "security.cookie_flags")?.status).toBe("not_applicable");
    expect(checks.find((check) => check.checkId === "security.active_exposure")?.status).toBe("not_verified");
    expect(checks.find((check) => check.checkId === "security.exposed_secret")?.status).toBe("fail");
    expect(output.issues.some((issue) => issue.checkId === "security.https")).toBe(true);
    expect(output.issues.some((issue) => issue.checkId === "security.exposed_secret")).toBe(true);
    expect(JSON.stringify(output)).not.toContain("sk_live_1234567890abcdefghijklmnop");
  }, 120_000);

  it("confirms active exposure from file content instead of an HTTP status alone", async () => {
    const server = createServer((request, response) => {
      if (request.url === "/robots.txt") { response.writeHead(404); response.end(); return; }
      if (request.url === "/.env") { response.writeHead(200, { "content-type": "text/plain" }); response.end("DATABASE_URL=masked-fixture-value\n"); return; }
      if (request.url === "/.git/config") { response.writeHead(200, { "content-type": "text/html" }); response.end("<html><body>not a git config</body></html>"); return; }
      response.writeHead(404, { "content-type": "text/html" }); response.end("<!doctype html><html><body>not found</body></html>");
    });
    servers.push(server);
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const address = server.address();
    if (!address || typeof address === "string") throw new Error("browser fixture failed to bind");
    const output = await scanPublicSite(`http://127.0.0.1:${address.port}/`, { allowLocalTargets: true, activeSecurityChecks: true, maxPages: 1, maxNetworkRequests: 30, maxResourceBytes: 128_000, maxTotalBytes: 1_000_000, maxScreenshotBytes: 0, timeoutMs: 10_000 });
    expect(output.pages[0]?.checkResults.find((check) => check.checkId === "security.active_exposure")?.status).toBe("fail");
    expect(output.issues.some((issue) => issue.checkId === "security.active_exposure" && issue.evidence.includes("values were not stored"))).toBe(true);
    expect(JSON.stringify(output)).not.toContain("masked-fixture-value");
  }, 120_000);
});
