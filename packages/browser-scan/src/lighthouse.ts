import { chromium } from "playwright";
import puppeteer from "puppeteer-core";
import lighthouse from "lighthouse";
import { createPinnedEgressProxy, type SafeUrlOptions } from "@bug-meter/network";
import type { BrowserCheckResult } from "./index.js";

type AuditOptions = SafeUrlOptions & { maxConnections: number; maxBytes: number; maxResponseBytes: number; timeoutMs: number; signal?: AbortSignal };
type LighthouseOutput = { lhr?: { categories?: Record<string, { score: number | null }>; audits?: Record<string, { numericValue?: number; displayValue?: string }> } };
const metricIds = ["first-contentful-paint", "largest-contentful-paint", "total-blocking-time", "cumulative-layout-shift", "speed-index"] as const;

export async function runLighthouseAudits(url: string, options: AuditOptions): Promise<BrowserCheckResult[]> {
  const proxy = await createPinnedEgressProxy(options);
  const checks: BrowserCheckResult[] = [];
  try {
    for (const formFactor of ["mobile", "desktop"] as const) {
      if (options.signal?.aborted) {
        checks.push({ checkId: `lighthouse.performance.${formFactor}`, status: "not_verified", reason: "Scan was cancelled before this Lighthouse run." });
        continue;
      }
      let browser: Awaited<ReturnType<typeof puppeteer.launch>> | undefined;
      try {
        browser = await puppeteer.launch({
          executablePath: chromium.executablePath(),
          headless: true,
          timeout: options.timeoutMs,
          protocolTimeout: options.timeoutMs,
          handleSIGINT: false,
          handleSIGHUP: false,
          handleSIGTERM: false,
          args: [
            "--headless=new", "--disable-background-networking", "--disable-component-update", "--disable-default-apps",
            "--disable-quic", "--force-webrtc-ip-handling-policy=disable_non_proxied_udp", "--no-first-run", "--disable-sync",
            `--proxy-server=${proxy.url}`, "--proxy-bypass-list=<-loopback>",
          ],
        });
        const config = {
          extends: "lighthouse:default",
          settings: {
            formFactor,
            screenEmulation: formFactor === "mobile"
              ? { mobile: true, width: 390, height: 844, deviceScaleFactor: 1, disabled: false }
              : { mobile: false, width: 1440, height: 900, deviceScaleFactor: 1, disabled: false },
            throttlingMethod: "simulate" as const,
            maxWaitForLoad: Math.min(45_000, options.timeoutMs),
            onlyCategories: ["performance"],
          },
        };
        const page = await browser.newPage();
        const run = lighthouse(url, { logLevel: "silent", output: "json" }, config, page);
        const output = await raceAbort(run, options.signal) as LighthouseOutput | undefined;
        checks.push(mapLighthousePerformance(formFactor, output));
      } catch (error) {
        const errorName = error instanceof Error ? error.name : "UnknownError";
        checks.push({ checkId: `lighthouse.performance.${formFactor}`, status: "not_verified", reason: `Lighthouse could not complete a safe performance run (${errorName}).` });
      } finally {
        await browser?.close();
      }
    }
  } finally {
    await proxy.close();
  }
  return checks;
}

export function mapLighthousePerformance(formFactor: "mobile" | "desktop", output: LighthouseOutput | undefined): BrowserCheckResult {
  const scoreValue = output?.lhr?.categories?.performance?.score;
  if (typeof scoreValue !== "number") return { checkId: `lighthouse.performance.${formFactor}`, status: "not_verified", reason: "Lighthouse did not return a performance score." };
  const score = Math.round(scoreValue * 100);
  const metrics = metricIds.flatMap((id) => {
    const metric = output?.lhr?.audits?.[id];
    return metric && typeof metric.numericValue === "number" ? [`${friendlyMetric(id)}: ${metric.displayValue ?? `${Math.round(metric.numericValue)} ms`} (lab)`] : [];
  });
  return {
    checkId: `lighthouse.performance.${formFactor}`,
    status: score >= 90 ? "pass" : score >= 50 ? "warn" : "fail",
    evidence: `Lighthouse ${formFactor} lab performance score: ${score}/100.`,
    details: metrics.length > 0 ? metrics : ["No lab timing metrics were returned."],
  };
}

function friendlyMetric(id: string): string {
  const names: Record<string, string> = {
    "first-contentful-paint": "First Contentful Paint", "largest-contentful-paint": "Largest Contentful Paint",
    "total-blocking-time": "Total Blocking Time", "cumulative-layout-shift": "Cumulative Layout Shift", "speed-index": "Speed Index",
  };
  return names[id] ?? id;
}
async function raceAbort<T>(promise: Promise<T>, signal?: AbortSignal): Promise<T> {
  if (!signal) return promise;
  if (signal.aborted) throw new Error("scan cancelled");
  let listener: (() => void) | undefined;
  try {
    return await Promise.race([promise, new Promise<never>((_, reject) => {
      listener = () => reject(new Error("scan cancelled"));
      signal.addEventListener("abort", listener, { once: true });
    })]);
  } finally { if (listener) signal.removeEventListener("abort", listener); }
}
