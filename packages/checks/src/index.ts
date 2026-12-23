export type CheckStatus = "pass" | "fail" | "warn" | "not_verified" | "not_applicable";
export type CheckConfidence = "confirmed" | "likely" | "heuristic";

export interface CheckDefinition {
  id: string;
  category: "security" | "functionality" | "ui_ux" | "performance" | "accessibility" | "seo";
  severity: "critical" | "high" | "medium" | "low";
  weight: number;
  detectionMethod: string;
  passCriteria: string;
  failCriteria: string;
  fixTemplate: string;
}

export type ScoreCategory = CheckDefinition["category"];
export type ScoredCheck = { checkId: string; status: CheckStatus; category?: ScoreCategory; weight?: number };
export type CategoryScore = { category: ScoreCategory; score: number | null; coverage: number; state: "scored" | "insufficient_data" | "not_run"; passed: number; failed: number; warned: number; notVerified: number; notApplicable: number };
export type ScanScore = { version: "phase5-v1"; overallScore: number | null; state: "scored" | "partial" | "insufficient_data"; categories: CategoryScore[]; counts: Record<CheckStatus, number> };

const categoryWeights: Record<ScoreCategory, number> = { security: 30, functionality: 20, ui_ux: 15, performance: 15, accessibility: 12, seo: 8 };
const definitions: CheckDefinition[] = [
  { id: "security.https", category: "security", severity: "high", weight: 2, detectionMethod: "Top-level URL protocol", passCriteria: "HTTPS", failCriteria: "HTTP", fixTemplate: "Serve the site over HTTPS." },
  { id: "security.csp", category: "security", severity: "high", weight: 2, detectionMethod: "Response header", passCriteria: "Content-Security-Policy present", failCriteria: "Missing CSP", fixTemplate: "Add a restrictive Content-Security-Policy response header." },
  { id: "security.x_content_type_options", category: "security", severity: "medium", weight: 1, detectionMethod: "Response header", passCriteria: "nosniff", failCriteria: "Missing or invalid header", fixTemplate: "Set X-Content-Type-Options: nosniff." },
  { id: "security.referrer_policy", category: "security", severity: "low", weight: 1, detectionMethod: "Response header", passCriteria: "Safe Referrer-Policy", failCriteria: "Missing or unsafe header", fixTemplate: "Set a restrictive Referrer-Policy." },
  { id: "security.permissions_policy", category: "security", severity: "low", weight: 1, detectionMethod: "Response header", passCriteria: "Permissions-Policy present", failCriteria: "Missing header", fixTemplate: "Set a Permissions-Policy for browser capabilities." },
  { id: "security.hsts", category: "security", severity: "medium", weight: 1, detectionMethod: "HTTPS response header", passCriteria: "Strict-Transport-Security present", failCriteria: "Missing HSTS over HTTPS", fixTemplate: "Enable HSTS after confirming all subdomains support HTTPS." },
  { id: "security.cookie_flags", category: "security", severity: "medium", weight: 2, detectionMethod: "Set-Cookie attributes", passCriteria: "Observed cookies include Secure, HttpOnly and SameSite", failCriteria: "One or more observed cookies lack a recommended attribute", fixTemplate: "Set Secure, HttpOnly and SameSite on session cookies." },
  { id: "security.server_disclosure", category: "security", severity: "low", weight: 1, detectionMethod: "Server response headers", passCriteria: "No product/version disclosure", failCriteria: "Product or version exposed", fixTemplate: "Remove detailed Server and X-Powered-By headers." },
  { id: "security.active_exposure", category: "security", severity: "critical", weight: 3, detectionMethod: "Ownership-authorized safe GET probes", passCriteria: "No confirmed sensitive files exposed", failCriteria: "Sensitive file contents confirmed", fixTemplate: "Remove public access to configuration and repository files, rotate exposed secrets, and review access logs." },
];
export const CHECK_DEFINITIONS = definitions;

function canonicalCheckId(checkId: string): string {
  const first = checkId.indexOf(":");
  return first >= 0 ? checkId.slice(first + 1).replace(/:\d+$/, "") : checkId;
}
function categoryFor(checkId: string): ScoreCategory {
  const id = canonicalCheckId(checkId);
  if (id.startsWith("security.")) return "security";
  if (id.startsWith("accessibility.")) return "accessibility";
  if (id.startsWith("lighthouse.")) return "performance";
  if (id.startsWith("seo.")) return "seo";
  if (id.startsWith("ui.") || id.startsWith("layout.")) return "ui_ux";
  return "functionality";
}
function weightFor(checkId: string, category: ScoreCategory): number {
  const id = canonicalCheckId(checkId);
  const known = definitions.find((item) => item.id === id);
  if (known) return known.weight;
  if (category === "accessibility" && /critical|serious/i.test(id)) return 2;
  return 1;
}

export function calculateScanScore(checks: ScoredCheck[], securitySeverities: Array<"critical" | "high" | "medium" | "low"> = []): ScanScore {
  const allChecks: ScoredCheck[] = [...checks];
  for (const definition of definitions) if (definition.category === "security" && !allChecks.some((check) => canonicalCheckId(check.checkId) === definition.id)) {
    allChecks.push({ checkId: definition.id, status: "not_verified", category: "security", weight: definition.weight });
  }
  const counts: ScanScore["counts"] = { pass: 0, fail: 0, warn: 0, not_verified: 0, not_applicable: 0 };
  for (const check of allChecks) counts[check.status] += 1;
  const categories = (Object.keys(categoryWeights) as ScoreCategory[]).map((category): CategoryScore => {
    const selected = allChecks.filter((check) => (check.category ?? categoryFor(check.checkId)) === category);
    let applicable = 0; let verified = 0; let earned = 0;
    const summary: CategoryScore = { category, score: null, coverage: 0, state: "not_run", passed: 0, failed: 0, warned: 0, notVerified: 0, notApplicable: 0 };
    for (const check of selected) {
      const weight = check.weight ?? weightFor(check.checkId, category);
      if (check.status === "not_applicable") { summary.notApplicable += 1; continue; }
      applicable += weight;
      if (check.status === "not_verified") { summary.notVerified += 1; continue; }
      verified += weight;
      if (check.status === "pass") { earned += weight; summary.passed += 1; }
      if (check.status === "warn") { earned += weight * 0.5; summary.warned += 1; }
      if (check.status === "fail") summary.failed += 1;
    }
    summary.coverage = applicable ? Math.round((verified / applicable) * 100) : 0;
    if (selected.length && applicable === 0) summary.state = "not_run";
    else if (verified === 0) summary.state = selected.length ? "insufficient_data" : "not_run";
    else if (summary.coverage < 60) summary.state = "insufficient_data";
    else { summary.state = "scored"; summary.score = Math.round((earned / verified) * 100); }
    return summary;
  });
  const scored = categories.filter((category) => category.score !== null);
  let overallScore: number | null = null;
  if (scored.length) {
    const totalWeight = scored.reduce((total, item) => total + categoryWeights[item.category], 0);
    overallScore = Math.round(scored.reduce((total, item) => total + (item.score ?? 0) * categoryWeights[item.category], 0) / totalWeight);
    const security = categories.find((item) => item.category === "security");
    if (security?.score !== null && security && securitySeverities.includes("high")) security.score = Math.min(security.score, 70);
    if (security?.score !== null && security && securitySeverities.includes("critical")) security.score = Math.min(security.score, 30);
    if (securitySeverities.includes("critical")) overallScore = Math.min(overallScore, 40);
    else if (securitySeverities.includes("high") && security?.score !== null && security) {
      overallScore = Math.round(scored.reduce((total, item) => total + (item.category === "security" ? security.score as number : item.score ?? 0) * categoryWeights[item.category], 0) / totalWeight);
    }
  }
  const anyNoScore = categories.some((category) => category.score === null);
  return { version: "phase5-v1", overallScore, state: overallScore === null ? "insufficient_data" : anyNoScore ? "partial" : "scored", categories, counts };
}

