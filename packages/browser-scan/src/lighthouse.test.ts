import { describe, expect, it } from "vitest";
import { mapLighthousePerformance } from "./lighthouse.js";
import { createServer } from "node:http";
import { runLighthouseAudits } from "./lighthouse.js";

describe("Lighthouse performance result mapping", () => {
  it("keeps lab data explicit and maps score bands", () => {
    const result = mapLighthousePerformance("mobile", {
      lhr: {
        categories: { performance: { score: 0.94 } },
        audits: { "largest-contentful-paint": { numericValue: 2100, displayValue: "2.1 s" } },
      },
    });
    expect(result.status).toBe("pass");
    expect(result.evidence).toContain("94/100");
    expect(result.details?.[0]).toContain("Largest Contentful Paint: 2.1 s (lab)");
    expect(mapLighthousePerformance("desktop", { lhr: { categories: { performance: { score: 0.7 } } } }).status).toBe("warn");
    expect(mapLighthousePerformance("desktop", { lhr: { categories: { performance: { score: 0.2 } } } }).status).toBe("fail");
  });

  it("marks a missing score as not verified", () => {
    expect(mapLighthousePerformance("mobile", undefined)).toMatchObject({ status: "not_verified" });
  });

  it.runIf(process.env.RUN_LIGHTHOUSE_SMOKE === "true")("runs real mobile and desktop audits through the pinned local proxy", async () => {
    const server = createServer((_request, response) => {
      response.writeHead(200, { "content-type": "text/html; charset=utf-8" });
      response.end("<!doctype html><html lang=\"en\"><head><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>Audit fixture</title></head><body><main><h1>Audit fixture</h1><p>Static content for Lighthouse.</p></main></body></html>");
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const address = server.address();
    if (!address || typeof address === "string") throw new Error("Lighthouse fixture failed to bind.");
    try {
      const results = await runLighthouseAudits(`http://127.0.0.1:${address.port}/`, { allowLocalTargets: true, maxConnections: 40, maxBytes: 5_000_000, maxResponseBytes: 1_000_000, timeoutMs: 15_000 });
      expect(results).toHaveLength(2);
      expect(results.every((result) => result.status !== "not_verified"), JSON.stringify(results)).toBe(true);
      expect(results.every((result) => result.details?.some((detail) => detail.includes("(lab)"))), JSON.stringify(results)).toBe(true);
    } finally { await new Promise<void>((resolve) => server.close(() => resolve())); }
  }, 120_000);
});
