import "dotenv/config";
import process from "node:process";
import { createHash } from "node:crypto";
import mongoose from "mongoose";
import { Worker, UnrecoverableError, type Job } from "bullmq";
import { z } from "zod";
import { AuditLog, Evidence, Issue, Project, Scan, ScanPage, Subscription, TestCredential } from "@bug-meter/data/models";
import { decryptCredential } from "@bug-meter/data/credentials";
import { runLoggedInChecks, scanPublicSite, type LoggedInCredential, type LoggedInRecipe } from "@bug-meter/browser-scan";
import { calculateScanScore } from "@bug-meter/checks";
import { scanZipArchive } from "@bug-meter/code-scan";
import { safeGet, UnsafeDestinationError } from "@bug-meter/network";
import { createRedisConnection, getScanQueue, scanQueueName, type ScanJobData } from "@bug-meter/queue";
import { PrivateEvidenceStorage } from "@bug-meter/storage";

const env = z.object({
  NODE_ENV: z.enum(["development", "test", "production"]).default("development"),
  MONGODB_URI: z.string().min(1), REDIS_URL: z.string().url().default("redis://localhost:6379"),
  S3_ENDPOINT: z.string().url().optional(), S3_REGION: z.string().default("us-east-1"),
  S3_BUCKET: z.string().min(3).default("bug-meter-evidence"),
  S3_ACCESS_KEY_ID: z.string().min(1), S3_SECRET_ACCESS_KEY: z.string().min(16),
  S3_FORCE_PATH_STYLE: z.string().default("true").transform((value) => value === "true"),
  SCAN_MAX_PAGES: z.coerce.number().int().min(1).max(50).default(10),
  SCAN_TIMEOUT_MS: z.coerce.number().int().min(30_000).max(1_200_000).default(300_000),
  ALLOW_LOCAL_SCAN_TARGETS: z.string().default("false").transform((value) => value === "true"),
  CREDENTIAL_ENCRYPTION_KEY: z.string().optional(),
}).superRefine((value, context) => {
  if (value.NODE_ENV === "production" && value.ALLOW_LOCAL_SCAN_TARGETS) context.addIssue({ code: "custom", path: ["ALLOW_LOCAL_SCAN_TARGETS"], message: "Local scan targets are forbidden in production." });
}).parse(process.env);

const localTargets = env.NODE_ENV === "test" && env.ALLOW_LOCAL_SCAN_TARGETS;
const redis = createRedisConnection(env.REDIS_URL);
const queue = getScanQueue();
const evidenceStorage = new PrivateEvidenceStorage({
  ...(env.S3_ENDPOINT ? { endpoint: env.S3_ENDPOINT } : {}), region: env.S3_REGION, bucket: env.S3_BUCKET,
  accessKeyId: env.S3_ACCESS_KEY_ID, secretAccessKey: env.S3_SECRET_ACCESS_KEY, forcePathStyle: env.S3_FORCE_PATH_STYLE,
});
let stopping = false;

await mongoose.connect(env.MONGODB_URI);

const worker = new Worker<ScanJobData>(scanQueueName, async (job) => processScan(job), {
  connection: redis, concurrency: 1, limiter: { max: 30, duration: 60_000 }, lockDuration: 30_000, maxStalledCount: 1,
});

worker.on("failed", (job, error) => {
  if (!job || job.attemptsMade < (job.opts.attempts ?? 1)) return;
  const failureCode = error instanceof UnsafeDestinationError ? `destination_${error.reason}` : "scan_failed";
  void Scan.updateOne({ _id: job.data.scanId, ownerId: job.data.ownerId, status: { $in: ["queued", "running"] } }, {
    $set: { status: "failed", stage: "failed", failureCode, completedAt: new Date() },
  }).then(() => releaseUsageSlot(job.data.scanId, job.data.ownerId)).catch(() => console.error("scan_failure_state_update_failed", job.data.scanId));
});
worker.on("error", (error) => console.error("scan_worker_error", error.name));

async function processScan(job: Job<ScanJobData>): Promise<void> {
  const { scanId, projectId, ownerId } = job.data;
  const scan = await Scan.findOne({ _id: scanId, projectId, ownerId });
  if (!scan) throw new UnrecoverableError("Scan ownership or project record is unavailable.");
  if (["completed", "partial", "failed", "cancelled"].includes(scan.status)) return;
  if (scan.cancelRequestedAt) { await markCancelled(scanId, ownerId); return; }

  const project = await Project.findOne({ _id: projectId, ownerId }).select("url verification testRecipe").lean();
  if (!project) throw new UnrecoverableError("Project ownership could not be verified.");
  if (job.data.type === "code") { await processCodeScan(job); return; }
  const activeChecks = job.data.passiveOnly === false && ["full_public", "logged_in"].includes(job.data.type) && project.verification === "verified";
  if (job.data.passiveOnly === false && !activeChecks) { await markFailed(scanId, ownerId, "ownership_verification_required"); return; }
  if (job.data.type === "logged_in" && (!project.testRecipe || !env.CREDENTIAL_ENCRYPTION_KEY)) { await markFailed(scanId, ownerId, "logged_in_configuration_unavailable"); return; }

  const controller = new AbortController();
  let timedOut = false;
  const deadline = setTimeout(() => { timedOut = true; controller.abort(); }, env.SCAN_TIMEOUT_MS);
  const cancelWatch = setInterval(() => {
    void Scan.exists({ _id: scanId, ownerId, cancelRequestedAt: { $exists: true } }).then((requested) => {
      if (requested && !controller.signal.aborted) controller.abort();
    }).catch(() => controller.abort());
  }, 250);

  try {
    await Scan.updateOne({ _id: scanId, ownerId }, { $set: { status: "running", stage: "crawling_pages", startedAt: new Date() } });
    await job.updateProgress({ stage: "crawling_pages", completed: 0, total: 1 });
    const browserResult = await scanPublicSite(job.data.url, {
      allowLocalTargets: localTargets,
      maxPages: job.data.type === "quick_public" ? 1 : Math.min(job.data.maxPages ?? env.SCAN_MAX_PAGES, env.SCAN_MAX_PAGES),
      maxNetworkRequests: job.data.type === "quick_public" ? 60 : 150,
      maxResourceBytes: 1_000_000, maxTotalBytes: 50_000_000, maxScreenshotBytes: 25_000_000,
      timeoutMs: 15_000, runLighthouse: true, activeSecurityChecks: activeChecks, signal: controller.signal,
    });
    if (timedOut) { await markFailed(scanId, ownerId, "scan_timeout"); return; }
    if (controller.signal.aborted) { await markCancelled(scanId, ownerId); return; }
    if (job.data.type === "logged_in" && project.testRecipe && env.CREDENTIAL_ENCRYPTION_KEY) {
      const storedCredentials = await TestCredential.find({ projectId, ownerId, role: { $in: ["account_a", "account_b", "admin"] } }).select("role +ciphertext +nonce +authTag").lean();
      if (!storedCredentials.some((item) => item.role === "account_a") || !storedCredentials.some((item) => item.role === "account_b")) { await markFailed(scanId, ownerId, "two_test_accounts_required"); return; }
      const loginCredentials: LoggedInCredential[] = [];
      try {
        for (const credential of storedCredentials) {
          const decrypted = JSON.parse(decryptCredential(credential, env.CREDENTIAL_ENCRYPTION_KEY)) as { username?: unknown; password?: unknown };
          if (typeof decrypted.username !== "string" || typeof decrypted.password !== "string") throw new Error("credential_decryption_failed");
          loginCredentials.push({ role: credential.role as LoggedInCredential["role"], username: decrypted.username, password: decrypted.password });
        }
        const auth = await runLoggedInChecks(job.data.url, project.testRecipe as LoggedInRecipe, loginCredentials, { allowLocalTargets: localTargets, timeoutMs: 15_000, maxConnections: 120, maxBytes: 25_000_000, maxResponseBytes: 1_000_000, signal: controller.signal });
        browserResult.pages[0]?.checkResults.push(...auth.checks);
        browserResult.issues.push(...auth.issues);
      } catch (error) {
        if (controller.signal.aborted) { await markCancelled(scanId, ownerId); return; }
        await markFailed(scanId, ownerId, error instanceof Error && error.message === "credential_decryption_failed" ? "credential_decryption_failed" : "logged_in_checks_unavailable");
        return;
      } finally { for (const credential of loginCredentials) { credential.username = ""; credential.password = ""; } }
    }
    const checks: Array<{ checkId: string; status: "pass" | "fail" | "warn" | "not_verified" | "not_applicable"; evidence?: string; reason?: string; details?: string[]; viewport?: number }> = browserResult.pages.flatMap((page) => page.checkResults.map((check) => ({
      checkId: `${new URL(page.url).pathname.slice(0, 120)}:${check.checkId}${check.viewport ? `:${check.viewport}` : ""}`,
      status: check.status,
      ...(check.viewport ? { viewport: check.viewport } : {}),
      ...(check.evidence ? { evidence: check.evidence.slice(0, 1000) } : {}),
      ...(check.reason ? { reason: check.reason.slice(0, 500) } : {}),
      ...(check.details ? { details: check.details.slice(0, 30).map((detail) => detail.slice(0, 500)) } : {}),
    })));
    const partialReasons: string[] = [];
    if (checks.some((check) => check.status === "not_verified")) partialReasons.push("some_page_checks_not_verified");
    const expectedScreenshots = browserResult.pages.filter((page) => page.checkResults.some((check) => check.checkId.startsWith("ui."))).length * 8;
    if (browserResult.screenshots.length < expectedScreenshots) partialReasons.push("some_screenshots_not_captured");
    for (const page of browserResult.pages) {
      await ScanPage.findOneAndUpdate({ scanId, ownerId, url: page.url }, {
        $set: { projectId, url: page.url, ...(page.statusCode === undefined ? {} : { statusCode: page.statusCode }), ...(page.title ? { title: redactScanText(page.title).slice(0, 300) } : {}), capturedAt: new Date() },
      }, { upsert: true, new: true, setDefaultsOnInsert: true });
    }
    for (const issue of browserResult.issues) await upsertIssue({ scanId, ownerId, ...issue });
    await job.updateProgress({ stage: "saving_evidence", completed: 1, total: 2 });
    await Scan.updateOne({ _id: scanId, ownerId }, { $set: { stage: "saving_evidence" } });
    for (const screenshot of browserResult.screenshots) {
      if (timedOut) { await markFailed(scanId, ownerId, "scan_timeout"); return; }
      if (controller.signal.aborted) { await markCancelled(scanId, ownerId); return; }
      if (screenshot.bytes.length > 5_000_000) { partialReasons.push("screenshot_too_large"); continue; }
      try {
        const storageKey = await evidenceStorage.putEvidence(ownerId, scanId, screenshot.bytes, "image/png");
        await Evidence.create({ ownerId, scanId, kind: "screenshot", storageKey, pageUrl: screenshot.pageUrl, viewport: screenshot.viewport, screenshotKind: screenshot.kind });
      } catch (error) {
        console.error("screenshot_storage_failed", scanId, error instanceof Error ? error.name : "unknown");
        partialReasons.push("screenshot_storage_unavailable");
      }
    }
    if (browserResult.networkFailures.length > 0) {
      checks.push({ checkId: "browser.network_failures", status: "warn", evidence: `${browserResult.networkFailures.length} failed, blocked or HTTP error requests were recorded.`, details: browserResult.networkFailures.slice(0, 20) });
    }
    if (browserResult.consoleEvents.length > 0) {
      checks.push({ checkId: "browser.console_errors", status: "warn", evidence: `${browserResult.consoleEvents.length} console errors or warnings were recorded.`, details: browserResult.consoleEvents.slice(0, 20) });
    }
    if (partialReasons.length > 0) checks.push({ checkId: "evidence.screenshots", status: "not_verified", reason: [...new Set(partialReasons)].join(", ") });
    await Scan.updateOne({ _id: scanId, ownerId }, { $set: { stage: "saving_results" } });

    await job.updateProgress({ stage: "saving_results", completed: 2, total: 2 });
    if (timedOut) { await markFailed(scanId, ownerId, "scan_timeout"); return; }
    const latest = await Scan.findOne({ _id: scanId, ownerId }).select("cancelRequestedAt");
    if (latest?.cancelRequestedAt || controller.signal.aborted) { await markCancelled(scanId, ownerId); return; }
    const securityIssues = await Issue.find({ scanId, ownerId, category: "security" }).select("severity").lean();
    const scoring = calculateScanScore(checks, securityIssues.map((issue) => issue.severity as "critical" | "high" | "medium" | "low"));
    const finalStatus = partialReasons.length > 0 || scoring.state !== "scored" ? "partial" : "completed";
    await Scan.updateOne({ _id: scanId, ownerId }, { $set: { status: finalStatus, stage: finalStatus, completedAt: new Date(), checkResults: checks, scoring, scoringVersion: scoring.version }, $unset: { cancelRequestedAt: 1 } });
    await releaseUsageSlot(scanId, ownerId);
    await job.updateProgress({ stage: finalStatus, completed: 2, total: 2 });
  } finally {
    clearTimeout(deadline);
    clearInterval(cancelWatch);
  }
}

async function processCodeScan(job: Job<ScanJobData>): Promise<void> {
  const { scanId, ownerId, projectId } = job.data;
  const source = job.data.codeSource;
  if (!source) { await markFailed(scanId, ownerId, "code_source_missing"); return; }
  let sourceKey: string | undefined;
  try {
    await Scan.updateOne({ _id: scanId, ownerId }, { $set: { status: "running", stage: "analyzing_source", startedAt: new Date() } });
    await job.updateProgress({ stage: "analyzing_source", completed: 0, total: 1 });
    let archive: Buffer;
    if (source.kind === "zip") { sourceKey = source.storageKey; archive = await evidenceStorage.getSource(source.storageKey); }
    else {
      const [owner, repository] = source.repository.split("/");
      const archiveUrl = `https://api.github.com/repos/${encodeURIComponent(owner ?? "")}/${encodeURIComponent(repository ?? "")}/zipball/${source.ref.split("/").map(encodeURIComponent).join("/")}`;
      const response = await safeGet(archiveUrl, { maxBytes: 8_000_000, maxRedirects: 3, timeoutMs: 20_000, headers: { accept: "application/vnd.github+json", "x-github-api-version": "2022-11-28" } });
      if (response.status < 200 || response.status >= 300) { await markFailed(scanId, ownerId, response.status === 404 ? "github_repository_unavailable" : "github_archive_unavailable"); return; }
      archive = response.body;
    }
    if (!archive || archive.length < 22 || archive.length > 8_000_000) { await markFailed(scanId, ownerId, "code_archive_invalid"); return; }
    const result = scanZipArchive(archive);
    const checks = result.checks.map((check) => ({ checkId: `security.${check.checkId}`, status: check.status, evidence: check.evidence }));
    const severities: Array<"critical" | "high" | "medium" | "low"> = [];
    for (const finding of result.findings) {
      severities.push(finding.severity);
      const checkId = `security.${finding.checkId}`;
      const repositoryLink = source.kind === "github" ? `https://github.com/${source.repository}/blob/${encodeURIComponent(source.ref)}/${finding.file}#L${finding.line}` : undefined;
      await upsertIssue({ scanId, ownerId, checkId, category: "security", severity: finding.severity, confidence: finding.confidence, pageUrl: repositoryLink ?? `code://${finding.file}`, evidence: `Line ${finding.line}: ${finding.evidence}`, explanation: finding.explanation, recommendedFix: finding.recommendedFix, fixPrompt: `${finding.recommendedFix} Finding: ${finding.checkId} in ${finding.file} at line ${finding.line}.`, selector: `${finding.file}:${finding.line}` });
    }
    const scoring = calculateScanScore(checks.map((check) => ({ ...check, category: "security" as const })), severities);
    const partial = checks.some((check) => check.status === "not_verified");
    await Scan.updateOne({ _id: scanId, projectId, ownerId }, { $set: { status: partial ? "partial" : "completed", stage: partial ? "partial" : "completed", completedAt: new Date(), checkResults: checks, scoring, scoringVersion: "code-v1" } });
    await releaseUsageSlot(scanId, ownerId);
    await AuditLog.create({ ownerId, actorId: ownerId, action: "code_scan.completed", targetType: "Scan", targetId: scanId, metadata: { source: source.kind, filesScanned: result.filesScanned, findingCount: result.findings.length } });
    await job.updateProgress({ stage: partial ? "partial" : "completed", completed: 1, total: 1 });
  } catch (error) {
    const failureCode = error instanceof Error && ["archive_size_limit", "archive_limits_exceeded", "archive_path_traversal_blocked", "archive_symlink_blocked", "archive_duplicate_path_blocked", "archive_compression_ratio_exceeded", "archive_invalid"].includes(error.message) ? error.message : "code_scan_failed";
    await markFailed(scanId, ownerId, failureCode);
  } finally {
    if (sourceKey) await evidenceStorage.deleteSource(sourceKey).catch(() => console.error("code_source_delete_failed", scanId));
    await Scan.updateOne({ _id: scanId, ownerId }, { $unset: { codeSource: 1 } });
  }
}

async function upsertIssue(issue: {
  scanId: string; ownerId: string; checkId: string; category: string; severity: "critical" | "high" | "medium" | "low";
  confidence: "confirmed" | "likely" | "heuristic"; pageUrl: string; evidence: string; explanation: string;
  recommendedFix: string; fixPrompt: string; viewport?: number; selector?: string; boundingBox?: { x: number; y: number; width: number; height: number };
}): Promise<void> {
  const fingerprint = createHash("sha256").update(`${issue.checkId}\n${issue.pageUrl}\n${issue.viewport ?? ""}\n${issue.selector ?? ""}`).digest("hex");
  await Issue.findOneAndUpdate({ scanId: issue.scanId, ownerId: issue.ownerId, fingerprint }, {
    $set: { ...issue, fingerprint },
  }, { upsert: true, new: true, setDefaultsOnInsert: true });
}

async function markCancelled(scanId: string, ownerId: string): Promise<void> {
  await Scan.updateOne({ _id: scanId, ownerId }, { $set: { status: "cancelled", stage: "cancelled", completedAt: new Date() }, $unset: { cancelRequestedAt: 1 } });
  await releaseUsageSlot(scanId, ownerId);
}

async function markFailed(scanId: string, ownerId: string, failureCode: string): Promise<void> {
  await Scan.updateOne({ _id: scanId, ownerId }, { $set: { status: "failed", stage: "failed", failureCode, completedAt: new Date() }, $unset: { cancelRequestedAt: 1 } });
  await releaseUsageSlot(scanId, ownerId);
}

async function releaseUsageSlot(scanId: string, ownerId: string): Promise<void> {
  const scan = await Scan.findOneAndUpdate({ _id: scanId, ownerId, usageReservedAt: { $exists: true }, usageReleasedAt: { $exists: false } }, { $set: { usageReleasedAt: new Date() } }, { new: true }).select("_id");
  if (scan) await Subscription.updateOne({ ownerId, activeScans: { $gt: 0 } }, { $inc: { activeScans: -1 } });
}

function redactScanText(value: string): string {
  return value
    .replace(/\b(bearer\s+)[a-z0-9._~+/-]+=*/gi, "$1[masked]")
    .replace(/\b(sk|ghp|github_pat)_[a-z0-9_]{12,}\b/gi, "$1_[masked]")
    .replace(/((?:api[_-]?key|token|secret|password)\s*[:=]\s*)[^\s,;]+/gi, "$1[masked]");
}

async function recoverStuckScans(): Promise<void> {
  const cutoff = new Date(Date.now() - 5 * 60_000);
  await Scan.updateMany({ status: "running", updatedAt: { $lt: cutoff } }, { $set: { status: "queued", stage: "recovering" } });
  const staleQueued = await Scan.find({ status: "queued", updatedAt: { $lt: cutoff } }).limit(100).select("_id ownerId projectId type passiveOnly maxPages +codeSource").lean();
  for (const scan of staleQueued) {
    const jobId = String(scan._id);
    const existingJob = await queue.getJob(jobId);
    if (existingJob) {
      const state = await existingJob.getState();
      if (["waiting", "active", "delayed", "waiting-children"].includes(state)) continue;
      await existingJob.remove();
    }
    const project = await Project.findOne({ _id: scan.projectId, ownerId: scan.ownerId }).select("url verification").lean();
    if (!project) { await Scan.updateOne({ _id: scan._id, ownerId: scan.ownerId }, { $set: { status: "failed", stage: "failed", failureCode: "project_unavailable", completedAt: new Date() } }); continue; }
    const passiveOnly = scan.passiveOnly !== false;
    if (!passiveOnly && project.verification !== "verified") { await Scan.updateOne({ _id: scan._id, ownerId: scan.ownerId }, { $set: { status: "failed", stage: "failed", failureCode: "ownership_verification_required", completedAt: new Date() } }); continue; }
    const type = scan.type === "quick_public" || scan.type === "logged_in" || scan.type === "code" ? scan.type : "full_public";
    const codeSource = scan.type === "code" && scan.codeSource && typeof scan.codeSource === "object" ? scan.codeSource as ScanJobData["codeSource"] : undefined;
    await queue.add("public-scan", { scanId: jobId, projectId: String(scan.projectId), ownerId: String(scan.ownerId), url: project.url, type, passiveOnly, ...(scan.maxPages ? { maxPages: scan.maxPages } : {}), ...(codeSource ? { codeSource } : {}) }, { jobId });
  }
}

await recoverStuckScans();
const recoveryTimer = setInterval(() => { void recoverStuckScans().catch(() => console.error("scan_recovery_failed")); }, 60_000);
recoveryTimer.unref();
console.info("Bug Meter scan worker ready");

async function shutdown(signal: string): Promise<void> {
  if (stopping) return;
  stopping = true;
  console.info("scan_worker_shutdown", signal);
  clearInterval(recoveryTimer);
  await worker.close();
  await queue.close();
  await redis.quit();
  await evidenceStorage.close();
  await mongoose.disconnect();
  process.exit(0);
}
process.on("SIGINT", () => { void shutdown("SIGINT"); });
process.on("SIGTERM", () => { void shutdown("SIGTERM"); });
