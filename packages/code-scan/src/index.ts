import { unzipSync, strFromU8 } from "fflate";
import ts from "typescript";

export type CodeFinding = { checkId: string; severity: "critical" | "high" | "medium" | "low"; confidence: "confirmed" | "likely" | "heuristic"; file: string; line: number; explanation: string; recommendedFix: string; evidence: string };
export type CodeScanResult = { findings: CodeFinding[]; filesScanned: number; checks: Array<{ checkId: string; status: "pass" | "fail" | "not_verified"; evidence: string }> };
export type CodeScanLimits = { maxArchiveBytes?: number; maxFiles?: number; maxFileBytes?: number; maxTotalExpandedBytes?: number };
type Entry = { name: string; compressedSize: number; size: number; symlink: boolean };
const CODE_EXTENSIONS = new Set([".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"]);
const TEXT_EXTENSIONS = new Set([...CODE_EXTENSIONS, ".json", ".yaml", ".yml", ".toml", ".env", ".md", ".txt", ".py", ".go", ".java", ".rb", ".php", ".cs", ".sql", ".sh"]);

export function scanZipArchive(archive: Uint8Array, limits: CodeScanLimits = {}): CodeScanResult {
  const maxArchiveBytes = limits.maxArchiveBytes ?? 8_000_000;
  const maxFiles = limits.maxFiles ?? 500;
  const maxFileBytes = limits.maxFileBytes ?? 2_000_000;
  const maxTotalExpandedBytes = limits.maxTotalExpandedBytes ?? 25_000_000;
  if (archive.length < 22 || archive.length > maxArchiveBytes) throw new Error("archive_size_limit");
  const entries = inspectZipDirectory(archive, maxFiles, maxFileBytes, maxTotalExpandedBytes);
  let files: Record<string, Uint8Array>;
  try { files = unzipSync(archive); } catch { throw new Error("archive_invalid"); }
  const findings: CodeFinding[] = [];
  const add = (finding: CodeFinding) => { if (!findings.some((item) => item.checkId === finding.checkId && item.file === finding.file && item.line === finding.line)) findings.push(finding); };
  const regularEntries = entries.filter((entry) => !entry.name.endsWith("/"));
  const fileNames = new Set(regularEntries.map((entry) => entry.name));
  const gitignore = fileNames.has(".gitignore") ? ".gitignore" : undefined;
  if (!gitignore || !hasEnvIgnoreRule(gitignore ? decodeText(files[gitignore] ?? new Uint8Array()) : "")) {
    add({ checkId: "code.gitignore.environment_files", severity: "medium", confidence: "likely", file: gitignore ?? ".gitignore", line: 1, explanation: "The repository does not clearly ignore .env files while preserving the example template.", recommendedFix: "Add .env, .env.*, and !.env.example rules to .gitignore, then remove any real credentials from version control and rotate them.", evidence: gitignore ? "No matching ignore rules were found." : "No .gitignore file was found in the archive." });
  }
  for (const entry of regularEntries) {
    const name = entry.name;
    const lower = name.toLowerCase();
    if (/(^|\/)(?:\.env(?:\.[^/]*)?|id_rsa|id_ed25519|credentials\.json)$/.test(lower) && !/(^|\/)(?:\.env\.example|\.env\.sample)$/.test(lower)) {
      add({ checkId: "code.committed_secret_file", severity: "critical", confidence: "confirmed", file: name, line: 1, explanation: "A credential-bearing environment or private-key file is included in the uploaded repository archive.", recommendedFix: "Remove this file from version control, add it to .gitignore, rotate every credential it contained, and review repository history.", evidence: "Sensitive filename detected; file contents were not included in scan output." });
    }
    if (entry.size === 0 || entry.size > maxFileBytes || !TEXT_EXTENSIONS.has(extension(name))) continue;
    const bytes = files[name];
    if (!bytes || bytes.length > maxFileBytes || bytes.includes(0)) continue;
    const text = decodeText(bytes);
    scanSecrets(name, text, add);
    if (CODE_EXTENSIONS.has(extension(name))) scanAst(name, text, add);
  }
  findings.sort((a, b) => severityRank(a.severity) - severityRank(b.severity) || a.file.localeCompare(b.file) || a.line - b.line);
  const findingsById = new Map<string, CodeFinding[]>();
  for (const finding of findings) findingsById.set(finding.checkId, [...(findingsById.get(finding.checkId) ?? []), finding]);
  const checkIds = ["code.committed_secret_file", "code.hardcoded_secret", "code.gitignore.environment_files", "code.sql_string_concatenation", "code.dynamic_code_execution", "code.client_controlled_price", "code.signup_role_injection", "code.route_auth_review", "code.webhook_signature_review", "code.permissive_cors"];
  const checks = checkIds.map((checkId) => {
    const count = findingsById.get(checkId)?.length ?? 0;
    return count ? { checkId, status: "fail" as const, evidence: `${count} potential finding(s); inspect the listed file and line.` } : { checkId, status: "not_verified" as const, evidence: "Static analysis did not establish this property across every framework and call path." };
  });
  return { findings, filesScanned: regularEntries.filter((entry) => entry.size > 0 && entry.size <= maxFileBytes && TEXT_EXTENSIONS.has(extension(entry.name))).length, checks };
}

function inspectZipDirectory(bytes: Uint8Array, maxFiles: number, maxFileBytes: number, maxTotalBytes: number): Entry[] {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const floor = Math.max(0, bytes.length - 65_557);
  let eocd = -1;
  for (let offset = bytes.length - 22; offset >= floor; offset--) if (view.getUint32(offset, true) === 0x06054b50) { eocd = offset; break; }
  if (eocd < 0) throw new Error("archive_invalid");
  const disk = view.getUint16(eocd + 4, true); const centralDisk = view.getUint16(eocd + 6, true);
  const onDiskCount = view.getUint16(eocd + 8, true); const count = view.getUint16(eocd + 10, true);
  const centralSize = view.getUint32(eocd + 12, true); const centralOffset = view.getUint32(eocd + 16, true);
  if (disk || centralDisk || onDiskCount !== count || count === 0 || count === 0xffff || centralOffset === 0xffffffff || centralSize === 0xffffffff || count > maxFiles || centralOffset + centralSize > eocd) throw new Error("archive_limits_exceeded");
  const entries: Entry[] = []; let offset = centralOffset; let totalSize = 0;
  const names = new Set<string>();
  for (let index = 0; index < count; index++) {
    if (offset + 46 > bytes.length || view.getUint32(offset, true) !== 0x02014b50) throw new Error("archive_invalid");
    const madeBy = view.getUint16(offset + 4, true); const flags = view.getUint16(offset + 8, true);
    const compressedSize = view.getUint32(offset + 20, true); const size = view.getUint32(offset + 24, true);
    const nameLength = view.getUint16(offset + 28, true); const extraLength = view.getUint16(offset + 30, true); const commentLength = view.getUint16(offset + 32, true);
    const externalAttributes = view.getUint32(offset + 38, true); const next = offset + 46 + nameLength + extraLength + commentLength;
    if (next > bytes.length || flags & 1 || compressedSize === 0xffffffff || size === 0xffffffff || size > maxFileBytes) throw new Error("archive_limits_exceeded");
    const name = normalizeArchivePath(strFromU8(bytes.subarray(offset + 46, offset + 46 + nameLength)));
    if (names.has(name)) throw new Error("archive_duplicate_path_blocked");
    names.add(name);
    const unixMode = (madeBy >>> 8) === 3 ? externalAttributes >>> 16 : 0;
    const symlink = (unixMode & 0o170000) === 0o120000;
    if (symlink) throw new Error("archive_symlink_blocked");
    if (compressedSize === 0 && size > 0 || compressedSize > 0 && size / compressedSize > 100) throw new Error("archive_compression_ratio_exceeded");
    totalSize += size;
    if (totalSize > maxTotalBytes) throw new Error("archive_limits_exceeded");
    entries.push({ name, compressedSize, size, symlink }); offset = next;
  }
  if (offset !== centralOffset + centralSize) throw new Error("archive_invalid");
  return entries;
}

function normalizeArchivePath(raw: string): string {
  const name = raw.replaceAll("\\", "/");
  const segments = name.split("/");
  if (!name || name.includes("\0") || name.startsWith("/") || /^[a-z]:/i.test(name) || segments.some((segment) => segment === "..") || segments.some((segment) => segment === ".")) throw new Error("archive_path_traversal_blocked");
  return segments.filter(Boolean).join("/") + (name.endsWith("/") ? "/" : "");
}

function scanSecrets(file: string, text: string, add: (finding: CodeFinding) => void): void {
  const lines = text.split(/\r?\n/);
  const patterns: Array<{ id: string; pattern: RegExp; severity: CodeFinding["severity"]; label: string }> = [
    { id: "code.hardcoded_secret", pattern: /\b(?:api[_-]?key|secret|password|access[_-]?token|private[_-]?key)\b\s*[:=]\s*["'`]([^\s"'`]{8,})/i, severity: "critical", label: "Credential-like value assigned in source" },
    { id: "code.hardcoded_secret", pattern: /\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/, severity: "critical", label: "AWS access key pattern" },
    { id: "code.hardcoded_secret", pattern: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/, severity: "critical", label: "Private key block" },
    { id: "code.hardcoded_secret", pattern: /\b(?:gh[pousr]_[A-Za-z0-9_]{30,}|github_pat_[A-Za-z0-9_]{30,}|sk_live_[A-Za-z0-9]{16,})\b/, severity: "critical", label: "Known token format" },
  ];
  lines.forEach((line, index) => {
    for (const item of patterns) if (item.pattern.test(line)) add({ checkId: item.id, severity: item.severity, confidence: "likely", file, line: index + 1, explanation: `${item.label} may be committed.`, recommendedFix: "Remove the value, rotate or revoke the credential, move secrets to a server-side secret manager, and inspect repository history.", evidence: "Potential secret value masked." });
  });
}

function scanAst(file: string, text: string, add: (finding: CodeFinding) => void): void {
  const ext = extension(file); const kind = ext === ".tsx" ? ts.ScriptKind.TSX : ext === ".jsx" ? ts.ScriptKind.JSX : ext === ".js" || ext === ".mjs" || ext === ".cjs" ? ts.ScriptKind.JS : ts.ScriptKind.TS;
  const source = ts.createSourceFile(file, text, ts.ScriptTarget.Latest, true, kind);
  const lines = text.split(/\r?\n/);
  const report = (node: ts.Node, checkId: string, severity: CodeFinding["severity"], confidence: CodeFinding["confidence"], explanation: string, fix: string) => {
    const line = source.getLineAndCharacterOfPosition(node.getStart(source)).line + 1;
    add({ checkId, severity, confidence, file, line, explanation, recommendedFix: fix, evidence: safeEvidence(lines[line - 1] ?? "") });
  };
  const hasCallName = (node: ts.Node, names: string[]) => { let found = false; const visit = (item: ts.Node) => { if (ts.isCallExpression(item)) { const expression = item.expression; const callName = ts.isIdentifier(expression) ? expression.text : ts.isPropertyAccessExpression(expression) ? expression.name.text : ""; if (names.includes(callName)) found = true; } ts.forEachChild(item, visit); }; visit(node); return found; };
  const visit = (node: ts.Node) => {
    if (ts.isNewExpression(node) && ts.isIdentifier(node.expression) && node.expression.text === "Function") report(node, "code.dynamic_code_execution", "high", "confirmed", "Dynamic function construction is used.", "Remove dynamic function construction; parse and validate input as data instead.");
    if (ts.isCallExpression(node)) {
      const expression = node.expression;
      const name = ts.isIdentifier(expression) ? expression.text : ts.isPropertyAccessExpression(expression) ? expression.name.text : "";
      if (name === "eval" || name === "Function") report(node, "code.dynamic_code_execution", "high", "confirmed", "Dynamic code execution is used.", "Remove eval or Function construction; parse and validate input as data instead.");
      if (["query", "execute", "raw"].includes(name) && node.arguments.some((argument) => ts.isBinaryExpression(argument) || ts.isTemplateExpression(argument))) report(node, "code.sql_string_concatenation", "high", "heuristic", "A database call receives a concatenated or interpolated expression that may contain untrusted input.", "Use parameterized queries and pass untrusted values as parameters.");
      if (["get", "post", "put", "patch", "delete"].includes(name) && node.arguments.length >= 2) {
        const routeBody = node.arguments.slice(1).map((argument) => argument.getText(source)).join(" ");
        const guarded = /\b(?:requireAuth|authenticate|isAuthenticated|authorize|requireRole|verifySession)\b/.test(routeBody);
        if (!guarded) report(node, "code.route_auth_review", "medium", "heuristic", "This route declaration does not visibly include a common authentication or authorization guard. Global middleware and framework-specific guards are not inferred.", "Review this route and its router-level middleware; enforce authentication and record ownership on the server.");
      }
    }
    if (ts.isPropertyAssignment(node) && ts.isIdentifier(node.name)) {
      const key = node.name.text.toLowerCase(); const initializer = node.initializer.getText(source);
      if (["price", "total", "discount", "stock"].includes(key) && /(?:req|request|ctx)\s*\.\s*body|\bbody\s*\./i.test(initializer)) report(node, "code.client_controlled_price", "critical", "likely", `The ${key} field appears to be assigned from client request data.`, "Load price, discount and stock values from trusted server-side records; validate quantity and recompute totals on the server.");
      if (key === "role" && /(?:req|request|ctx)\s*\.\s*body|\bbody\s*\./i.test(initializer)) report(node, "code.signup_role_injection", "critical", "likely", "The role field appears to accept client request data.", "Set the signup role on the server and reject or ignore role values supplied by the client.");
      if (key === "origin" && initializer.replace(/["'`]/g, "").trim() === "*") report(node, "code.permissive_cors", "high", "confirmed", "CORS is configured to allow every origin.", "Set an explicit allowlist of trusted application origins.");
    }
    if (ts.isPropertyAccessExpression(node) && ts.isIdentifier(node.expression) && node.expression.text === "process" && node.name.text === "env") {
      const isPublic = /(^|\/)client\//i.test(file) || /(?:app|pages)\/.*(?:component|page)\.[jt]sx?$/i.test(file);
      if (isPublic) report(node, "code.frontend_environment_access", "medium", "heuristic", "Frontend code references process.env; confirm no server-only values are exposed in the client bundle.", "Keep backend keys in server-only modules and expose only explicitly public variables.");
    }
    ts.forEachChild(node, visit);
  };
  visit(source);
  if (/webhook/i.test(file) && !hasCallName(source, ["constructEvent", "verifySignature", "verifyWebhookSignature", "validateSignature"])) report(source, "code.webhook_signature_review", "high", "heuristic", "This file refers to a webhook but no common signature verification call was identified.", "Verify the provider signature against the raw request body before processing a webhook.");
}

function hasEnvIgnoreRule(text: string): boolean { return /(?:^|\n)\s*\.env(?:\s|$)/m.test(text) && /(?:^|\n)\s*\.env\.\*(?:\s|$)/m.test(text) && /(?:^|\n)\s*!\.env\.example(?:\s|$)/m.test(text); }
function extension(name: string): string { const index = name.lastIndexOf("."); return index < 0 ? "" : name.slice(index).toLowerCase(); }
function decodeText(bytes: Uint8Array): string { return new TextDecoder("utf-8", { fatal: false }).decode(bytes); }
function safeEvidence(line: string): string { return line.replace(/(\b(?:api[_-]?key|secret|password|token)\b\s*[:=]\s*)[^\s,;]+/gi, "$1[masked]").replace(/\b(?:gh[pousr]_[A-Za-z0-9_]{8,}|github_pat_[A-Za-z0-9_]{8,}|AKIA[A-Z0-9]{16})\b/g, "[masked]").slice(0, 220); }
function severityRank(severity: CodeFinding["severity"]): number { return ({ critical: 0, high: 1, medium: 2, low: 3 })[severity]; }
