import { describe, expect, it } from "vitest";
import { compareIssueFingerprints, redactSharedIssue } from "./report-utils.js";

describe("report sharing and comparison", () => {
  it("marks findings added, fixed and remaining by stable fingerprint", () => {
    const result = compareIssueFingerprints([{ fingerprint: "same", name: "same" }, { fingerprint: "new", name: "new" }], [{ fingerprint: "same", name: "same" }, { fingerprint: "old", name: "old" }]);
    expect(result.added.map((item) => item.name)).toEqual(["new"]);
    expect(result.fixed.map((item) => item.name)).toEqual(["old"]);
    expect(result.remaining.map((item) => item.name)).toEqual(["same"]);
  });

  it("removes selectors, element geometry and raw evidence from shared findings", () => {
    const issue = redactSharedIssue({ id: "issue", scanId: "internal-scan", fingerprint: "internal-fingerprint", evidence: "raw private value", selector: "#private", boundingBox: { x: 10 }, explanation: "A public issue." });
    expect(issue).toEqual({ id: "issue", explanation: "A public issue.", evidence: "Evidence is hidden in shared reports." });
  });
});
