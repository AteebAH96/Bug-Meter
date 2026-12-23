import { describe, expect, it } from "vitest";
import { calculateScanScore } from "./index.js";

describe("scan scoring", () => {
  it("uses pass, warn and fail credits and reports insufficient coverage", () => {
    const score = calculateScanScore([
      { checkId: "security.https", status: "pass" },
      { checkId: "security.csp", status: "warn" },
      { checkId: "security.hsts", status: "fail" },
    ]);
    const security = score.categories.find((category) => category.category === "security");
    expect(security?.score).toBeNull();
    expect(security?.coverage).toBe(36);
    expect(security?.state).toBe("insufficient_data");
    expect(score.overallScore).toBeNull();
  });

  it("reweights scored categories, marks partial coverage and applies critical security caps", () => {
    const score = calculateScanScore([
      { checkId: "security.https", status: "fail" },
      { checkId: "security.csp", status: "pass" },
      { checkId: "security.x_content_type_options", status: "pass" },
      { checkId: "security.referrer_policy", status: "pass" },
      { checkId: "security.permissions_policy", status: "pass" },
      { checkId: "security.hsts", status: "pass" },
      { checkId: "security.cookie_flags", status: "pass" },
      { checkId: "security.server_disclosure", status: "pass" },
      { checkId: "security.active_exposure", status: "pass" },
      { checkId: "ui.horizontal_overflow", status: "pass" },
    ], ["critical"]);
    expect(score.categories.find((category) => category.category === "security")?.score).toBe(30);
    expect(score.overallScore).toBe(40);
    expect(score.state).toBe("partial");
  });
});
