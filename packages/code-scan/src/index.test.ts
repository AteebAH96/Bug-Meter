import { strToU8, zipSync } from "fflate";
import { describe, expect, it } from "vitest";
import { scanZipArchive } from "./index.js";

describe("safe static code scans", () => {
  it("finds secret files and AST-confirmed unsafe patterns while masking secret values", () => {
    const archive = zipSync({
      ".env": strToU8("PROD_PASSWORD=verysecretvalue\n"),
      ".gitignore": strToU8("node_modules\n"),
      "src/routes.ts": strToU8('router.post("/signup", (req, res) => { const user = { role: req.body.role, price: req.body.price }; eval(req.body.code); db.query("select * from users " + req.body.name); return user; });\n'),
      "src/secrets.ts": strToU8('const apiKey = "verysecretvalue123";\n'),
    });
    const result = scanZipArchive(archive);
    const ids = result.findings.map((finding) => finding.checkId);
    expect(ids).toContain("code.committed_secret_file");
    expect(ids).toContain("code.hardcoded_secret");
    expect(ids).toContain("code.client_controlled_price");
    expect(ids).toContain("code.signup_role_injection");
    expect(ids).toContain("code.dynamic_code_execution");
    expect(ids).toContain("code.sql_string_concatenation");
    expect(JSON.stringify(result)).not.toContain("verysecretvalue");
    expect(result.filesScanned).toBe(3);
  });

  it("rejects traversal paths, excessive compressed expansion and oversized archives", () => {
    expect(() => scanZipArchive(zipSync({ "../outside.ts": strToU8("const x = 1") }))).toThrow("archive_path_traversal_blocked");
    expect(() => scanZipArchive(zipSync({ "src/repeat.txt": strToU8("A".repeat(500_000)) }))).toThrow("archive_compression_ratio_exceeded");
    expect(() => scanZipArchive(new Uint8Array(8_000_001))).toThrow("archive_size_limit");
  });

  it("does not claim a clean result when static analysis cannot prove a property", () => {
    const result = scanZipArchive(zipSync({ ".gitignore": strToU8(".env\n.env.*\n!.env.example\n"), "app.ts": strToU8("export const ready = true;") }));
    expect(result.findings).toHaveLength(0);
    expect(result.checks.every((check) => check.status === "not_verified")).toBe(true);
  });
});
