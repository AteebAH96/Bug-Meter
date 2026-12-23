import { describe, expect, it } from "vitest";
import { checkScanPlanGate, createProjectSchema, PLAN_LIMITS, signupSchema, websiteUrlSchema } from "./index.js";

describe("request schemas", () => {
  it("normalizes email addresses and rejects short passwords", () => {
    expect(signupSchema.parse({ email: "USER@example.com", password: "a-secure-password" }).email).toBe("user@example.com");
    expect(signupSchema.safeParse({ email: "user@example.com", password: "short" }).success).toBe(false);
  });

  it("rejects credentials embedded in project URLs", () => {
    expect(websiteUrlSchema.safeParse("https://user:secret@example.com").success).toBe(false);
    expect(createProjectSchema.safeParse({ name: "Site", url: "file:///etc/passwd" }).success).toBe(false);
  });

  it("rejects unexpected project properties", () => {
    expect(createProjectSchema.safeParse({ name: "Site", url: "https://example.com", ownerId: "admin" }).success).toBe(false);
  });
});

describe("plan limits", () => {
  it("blocks monthly quota and concurrency limits at their configured boundaries", () => {
    expect(checkScanPlanGate("free", PLAN_LIMITS.free.scansPerMonth - 1, 0)).toBe("allowed");
    expect(checkScanPlanGate("free", PLAN_LIMITS.free.scansPerMonth, 0)).toBe("monthly_scan_limit");
    expect(checkScanPlanGate("pro", 0, PLAN_LIMITS.pro.maxConcurrentScans)).toBe("concurrency_limit");
  });
});
