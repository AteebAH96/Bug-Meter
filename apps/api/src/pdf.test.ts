import { describe, expect, it } from "vitest";
import { createPdfDocument } from "./pdf.js";

describe("PDF report document", () => {
  it("creates a valid multi-page PDF and escapes report text", () => {
    const pdf = createPdfDocument("Bug Meter (report)", Array.from({ length: 60 }, (_, index) => `Issue ${index}: (check) \\ evidence`));
    const text = pdf.toString("ascii");
    expect(text.startsWith("%PDF-1.4")).toBe(true);
    expect(text).toContain("/Count 2");
    expect(text).toContain("Bug Meter \\(report\\)");
    expect(text).toContain("startxref");
  });
});
