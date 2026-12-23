import "dotenv/config";
import process from "node:process";
import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import argon2 from "argon2";
import cookieParser from "cookie-parser";
import cors from "cors";
import express, { type NextFunction, type Request, type Response } from "express";
import mongoose from "mongoose";
import { z } from "zod";
import { resolveTxt } from "node:dns/promises";
import { createProjectSchema, loginSchema, PLAN_LIMITS, signupSchema, type PlanName } from "@bug-meter/shared";
import { Evidence, Issue, Project, Report, Scan, Session, AuditLog, Subscription, TestCredential, User } from "@bug-meter/data/models";
import { encryptCredential } from "@bug-meter/data/credentials";
import { safeGet, UnsafeDestinationError, validatePublicUrl } from "@bug-meter/network";
import { getScanQueue, type ScanJobData } from "@bug-meter/queue";
import { PrivateEvidenceStorage } from "@bug-meter/storage";
import { createPdfDocument } from "./pdf.js";
import { compareIssueFingerprints, redactSharedIssue } from "./report-utils.js";
import { getPlanSnapshot, releaseProjectReservation, releaseScanSlot, reserveProjectSlot, reserveScanSlot, rollbackScanReservation } from "./usage.js";

const env = z.object({
  NODE_ENV: z.enum(["development", "test", "production"]).default("development"),
  API_PORT: z.coerce.number().int().min(1).max(65535).default(4000),
  WEB_ORIGIN: z.string().url().default("http://localhost:3000"),
  MONGODB_URI: z.string().min(1),
  REDIS_URL: z.string().url().default("redis://localhost:6379"),
  COOKIE_SECURE: z.string().default("false").transform((value) => value === "true"),
  ALLOW_LOCAL_SCAN_TARGETS: z.string().default("false").transform((value) => value === "true"),
  S3_ENDPOINT: z.string().url().optional(), S3_REGION: z.string().default("us-east-1"), S3_BUCKET: z.string().min(3).default("bug-meter-evidence"),
  S3_ACCESS_KEY_ID: z.string().min(1).optional(), S3_SECRET_ACCESS_KEY: z.string().min(16).optional(), S3_FORCE_PATH_STYLE: z.string().default("true").transform((value) => value === "true"),
  CREDENTIAL_ENCRYPTION_KEY: z.string().optional(),
}).superRefine((value, context) => {
  if (value.NODE_ENV === "production" && value.ALLOW_LOCAL_SCAN_TARGETS) context.addIssue({ code: "custom", path: ["ALLOW_LOCAL_SCAN_TARGETS"], message: "Local scan targets are forbidden in production." });
}).parse(process.env);
const sessionCookie = "bm_session";
const csrfCookie = "bm_csrf";
const paginationSchema = z.object({ limit: z.coerce.number().int().min(1).max(100).default(25) }).strict();
const hash = (value: string) => createHash("sha256").update(value).digest("hex");
let privateEvidenceStorage: PrivateEvidenceStorage | undefined;
function getPrivateEvidenceStorage(): PrivateEvidenceStorage | null {
  if (!env.S3_ACCESS_KEY_ID || !env.S3_SECRET_ACCESS_KEY) return null;
  return privateEvidenceStorage ??= new PrivateEvidenceStorage({ ...(env.S3_ENDPOINT ? { endpoint: env.S3_ENDPOINT } : {}), region: env.S3_REGION, bucket: env.S3_BUCKET, accessKeyId: env.S3_ACCESS_KEY_ID, secretAccessKey: env.S3_SECRET_ACCESS_KEY, forcePathStyle: env.S3_FORCE_PATH_STYLE });
}

declare global { namespace Express { interface Request { userId: string } } }

const app = express();
app.disable("x-powered-by");
app.use(cors({ origin: env.WEB_ORIGIN, credentials: true, methods: ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"], allowedHeaders: ["Content-Type", "X-CSRF-Token", "X-Code-Scan-Authorization"] }));
app.use(express.json({ limit: "32kb", strict: true }));
app.use(cookieParser());
app.use((req, res, next) => {
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("Referrer-Policy", "no-referrer");
  res.setHeader("Cache-Control", "no-store");
  res.setHeader("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'");
  if (["POST", "PUT", "PATCH", "DELETE"].includes(req.method) && req.path !== "/api/auth/csrf") {
    const cookie = req.cookies[csrfCookie];
    const header = req.get("x-csrf-token");
    if (!cookie || !header || cookie !== header) { res.status(403).json({ error: "csrf_failed" }); return; }
  }
  next();
});

app.get("/health", (_req, res) => res.json({ status: "ok" }));
app.get("/api/auth/csrf", (_req, res) => {
  const token = randomBytes(32).toString("base64url");
  res.cookie(csrfCookie, token, { httpOnly: false, secure: env.COOKIE_SECURE, sameSite: "strict", path: "/", maxAge: 60 * 60 * 1000 });
  res.json({ csrfToken: token });
});

app.post("/api/auth/signup", asyncRoute(async (req, res) => {
  const input = signupSchema.parse(req.body);
  const existing = await User.exists({ email: input.email });
  if (existing) { res.status(409).json({ error: "account_unavailable" }); return; }
  const user = await User.create({ email: input.email, passwordHash: await argon2.hash(input.password, { type: argon2.argon2id }), role: "user" });
  await createSession(user.id, res);
  res.status(201).json({ user: { id: user.id, email: user.email, role: "user", emailVerified: false } });
}));

app.post("/api/auth/login", asyncRoute(async (req, res) => {
  const input = loginSchema.parse(req.body);
  const user = await User.findOne({ email: input.email, status: "active" }).select("+passwordHash");
  if (!user || !(await argon2.verify(user.passwordHash, input.password))) { res.status(401).json({ error: "invalid_credentials" }); return; }
  await createSession(user.id, res);
  res.json({ user: { id: user.id, email: user.email, role: user.role, emailVerified: Boolean(user.emailVerifiedAt) } });
}));

app.get("/api/auth/me", requireSession, asyncRoute(async (req, res) => {
  const user = await User.findById(req.userId).select("email role emailVerifiedAt");
  if (!user) { res.status(401).json({ error: "unauthenticated" }); return; }
  res.json({ user: { id: user.id, email: user.email, role: user.role, emailVerified: Boolean(user.emailVerifiedAt) } });
}));

app.post("/api/auth/logout", requireSession, asyncRoute(async (req, res) => {
  await Session.deleteOne({ ownerId: req.userId, tokenHash: hash(req.cookies[sessionCookie] as string) });
  res.clearCookie(sessionCookie, { httpOnly: true, secure: env.COOKIE_SECURE, sameSite: "strict", path: "/" });
  res.status(204).end();
}));

app.post("/api/projects", requireSession, asyncRoute(async (req, res) => {
  const input = createProjectSchema.parse(req.body);
  try { await reserveProjectSlot(req.userId); }
  catch (error) { if (error instanceof Error && error.message === "project_limit") { res.status(429).json({ error: "project_limit_reached" }); return; } throw error; }
  let project;
  try { project = await Project.create({ ownerId: req.userId, name: input.name, url: input.url }); }
  catch (error) { await releaseProjectReservation(req.userId); throw error; }
  res.status(201).json({ project: { id: project.id, name: project.name, url: project.url, verification: project.verification, createdAt: project.createdAt } });
}));

app.get("/api/account/plan", requireSession, asyncRoute(async (req, res) => {
  const usage = await getPlanSnapshot(req.userId);
  res.json({ plan: usage.plan, limits: usage.limits, usage: { scansUsed: usage.scansUsed, scansRemaining: Math.max(0, usage.limits.scansPerMonth - usage.scansUsed), activeScans: usage.activeScans, projectsUsed: usage.projectsUsed }, periodStart: usage.periodStart, periodEnd: usage.periodEnd, billing: "manual_admin_assignment" });
}));

app.get("/api/admin/overview", requireSession, requireAdmin, asyncRoute(async (_req, res) => {
  const [users, projects, scans, activeScans, latestScans] = await Promise.all([
    User.countDocuments(), Project.countDocuments(), Scan.countDocuments(), Scan.countDocuments({ status: { $in: ["queued", "running"] } }),
    Scan.find().sort({ createdAt: -1 }).limit(10).select("ownerId projectId type status stage createdAt failureCode").lean(),
  ]);
  res.json({ totals: { users, projects, scans, activeScans }, scans: latestScans.map((scan) => ({ id: String(scan._id), ownerId: String(scan.ownerId), projectId: String(scan.projectId), type: scan.type, status: scan.status, stage: scan.stage, createdAt: scan.createdAt, failureCode: scan.failureCode ?? null })) });
}));

app.get("/api/admin/users", requireSession, requireAdmin, asyncRoute(async (req, res) => {
  const query = paginationSchema.parse(req.query);
  const users = await User.find().sort({ createdAt: -1 }).limit(query.limit).select("email role status createdAt").lean();
  const usage = await Promise.all(users.map((user) => getPlanSnapshot(String(user._id))));
  res.json({ users: users.map((user, index) => { const snapshot = usage[index]; return { id: String(user._id), email: user.email, role: user.role, status: user.status, createdAt: user.createdAt, plan: snapshot?.plan ?? "free", scansUsed: snapshot?.scansUsed ?? 0, activeScans: snapshot?.activeScans ?? 0, projectsUsed: snapshot?.projectsUsed ?? 0 }; }) });
}));

app.get("/api/admin/projects", requireSession, requireAdmin, asyncRoute(async (req, res) => {
  const query = paginationSchema.parse(req.query);
  const projects = await Project.find().sort({ createdAt: -1 }).limit(query.limit).select("ownerId name url verification createdAt").lean();
  res.json({ projects: projects.map((project) => ({ id: String(project._id), ownerId: String(project.ownerId), name: project.name, url: project.url, verification: project.verification, createdAt: project.createdAt })) });
}));

app.patch("/api/admin/users/:userId/plan", requireSession, requireAdmin, asyncRoute(async (req, res) => {
  const userId = objectIdSchema.parse(req.params.userId);
  const input = z.object({ plan: z.enum(["free", "pro", "agency"]) }).strict().parse(req.body);
  const user = await User.findById(userId).select("email");
  if (!user) { res.status(404).json({ error: "user_not_found" }); return; }
  const now = new Date();
  const current = await Subscription.findOne({ ownerId: userId }).select("plan");
  const previousPlan = current?.plan ?? "free";
  const subscription = await Subscription.findOneAndUpdate({ ownerId: userId }, { $set: { plan: input.plan }, $setOnInsert: { scansUsed: 0, activeScans: 0, projectsUsed: await Project.countDocuments({ ownerId: userId }), periodStart: now, periodEnd: new Date(now.getTime() + 30 * 86400000) } }, { new: true, upsert: true, setDefaultsOnInsert: true });
  await AuditLog.create({ ownerId: req.userId, actorId: req.userId, action: "plan.assigned", targetType: "Subscription", targetId: userId, metadata: { userId, previousPlan, plan: input.plan } });
  res.json({ user: { id: userId, email: user.email, plan: subscription.plan, limits: PLAN_LIMITS[subscription.plan as PlanName] } });
}));

app.get("/api/admin/scans", requireSession, requireAdmin, asyncRoute(async (req, res) => {
  const query = paginationSchema.parse(req.query);
  const scans = await Scan.find().sort({ createdAt: -1 }).limit(query.limit).select("ownerId projectId type status stage createdAt startedAt completedAt failureCode scoring").lean();
  res.json({ scans: scans.map((scan) => ({ id: String(scan._id), ownerId: String(scan.ownerId), projectId: String(scan.projectId), type: scan.type, status: scan.status, stage: scan.stage, createdAt: scan.createdAt, startedAt: scan.startedAt ?? null, completedAt: scan.completedAt ?? null, failureCode: scan.failureCode ?? null, score: scan.scoring?.overallScore ?? null })) });
}));

app.post("/api/projects/:projectId/code-scans", requireSession, express.raw({ type: "application/zip", limit: "8mb" }), asyncRoute(async (req, res) => {
  const projectId = objectIdSchema.parse(req.params.projectId);
  const project = await Project.findOne({ _id: projectId, ownerId: req.userId }).select("url name");
  if (!project) { res.status(404).json({ error: "project_not_found" }); return; }
  const storage = getPrivateEvidenceStorage();
  if (!storage) { res.status(503).json({ error: "source_storage_unavailable" }); return; }
  const zipUpload = Buffer.isBuffer(req.body);
  const authorized = zipUpload ? req.get("x-code-scan-authorization") === "authorized" : req.body?.authorized === true;
  if (!authorized) { res.status(403).json({ error: "repository_authorization_required" }); return; }
  let codeSource: ScanJobData["codeSource"];
  let scanId: string | undefined;
  let sourceKey: string | undefined;
  let reservationHeld = false;
  let queued = false;
  try {
    if (zipUpload) {
      const archive = req.body as Buffer;
      if (archive.length < 22 || archive[0] !== 0x50 || archive[1] !== 0x4b) { res.status(400).json({ error: "invalid_zip_archive" }); return; }
      try { await reserveScanSlot(req.userId); reservationHeld = true; }
      catch (error) { if (respondWithPlanLimit(res, error)) return; throw error; }
      const scan = await Scan.create({ ownerId: req.userId, projectId, type: "code", passiveOnly: true, status: "queued", stage: "queued", scoringVersion: "code-v1", usageReservedAt: new Date() });
      scanId = scan.id;
      sourceKey = await storage.putSource(req.userId, scan.id, archive);
      codeSource = { kind: "zip", storageKey: sourceKey };
    } else {
      const input = z.object({ authorized: z.literal(true), repository: z.string().regex(/^[A-Za-z0-9_.-]{1,100}\/[A-Za-z0-9_.-]{1,100}$/), ref: z.string().min(1).max(200).regex(/^[A-Za-z0-9._/-]+$/).refine((ref) => !ref.startsWith("/") && !ref.endsWith("/") && !ref.includes("//") && !ref.split("/").some((segment) => segment === "." || segment === ".."), "Invalid Git reference.").default("HEAD") }).strict().parse(req.body);
      if (input.repository.split("/").some((segment) => segment === "." || segment === "..")) { res.status(400).json({ error: "invalid_repository" }); return; }
      try { await reserveScanSlot(req.userId); reservationHeld = true; }
      catch (error) { if (respondWithPlanLimit(res, error)) return; throw error; }
      const scan = await Scan.create({ ownerId: req.userId, projectId, type: "code", passiveOnly: true, status: "queued", stage: "queued", scoringVersion: "code-v1", usageReservedAt: new Date() });
      scanId = scan.id;
      codeSource = { kind: "github", repository: input.repository, ref: input.ref };
    }
    if (!scanId || !codeSource) throw new Error("code_scan_setup_failed");
    await Scan.updateOne({ _id: scanId, ownerId: req.userId }, { $set: { codeSource } });
    await getScanQueue().add("code-scan", { scanId, projectId, ownerId: req.userId, url: project.url, type: "code", passiveOnly: true, codeSource }, { jobId: scanId });
    queued = true;
    await AuditLog.create({ ownerId: req.userId, actorId: req.userId, action: "code_scan.queued", targetType: "Scan", targetId: scanId, metadata: { source: codeSource.kind, ...(codeSource.kind === "github" ? { repository: codeSource.repository } : {}) } });
    res.status(202).json({ scan: { id: scanId, status: "queued", stage: "queued", createdAt: new Date() } });
  } catch (error) {
    if (queued) throw error;
    if (sourceKey) await storage.deleteSource(sourceKey).catch(() => undefined);
    if (scanId) { await releaseScanSlot(scanId, req.userId, true); await Scan.deleteOne({ _id: scanId, ownerId: req.userId }).catch(() => undefined); }
    else if (reservationHeld) await rollbackScanReservation(req.userId);
    throw error;
  }
}));

app.get("/api/projects", requireSession, asyncRoute(async (req, res) => {
  const query = paginationSchema.parse(req.query);
  const limit = query.limit;
  const projects = await Project.find({ ownerId: req.userId }).sort({ createdAt: -1 }).limit(limit).select("name url verification createdAt").lean();
  res.json({ projects: projects.map((project) => ({ id: String(project._id), name: project.name, url: project.url, verification: project.verification, createdAt: project.createdAt })) });
}));

const objectIdSchema = z.string().regex(/^[a-f\d]{24}$/i);
const challengeSchema = z.object({ method: z.enum(["dns_txt", "well_known", "meta_tag"]) }).strict();
const recipePathSchema = z.string().min(1).max(2048).refine((path) => path.startsWith("/") && !path.startsWith("//") && !path.includes("\\") && !path.split("/").includes(".."), "Use a same-site path starting with one slash.");
const testRecipeSchema = z.object({ loginPagePath: recipePathSchema, loginSubmitPath: recipePathSchema, usernameSelector: z.string().min(1).max(200), passwordSelector: z.string().min(1).max(200), submitSelector: z.string().min(1).max(200), accountAPaths: z.array(recipePathSchema).max(12), accountBPaths: z.array(recipePathSchema).max(12), adminPaths: z.array(recipePathSchema).max(12), logoutPath: recipePathSchema.optional() }).strict();
const scanRequestSchema = z.object({ type: z.enum(["quick_public", "full_public", "logged_in"]), passiveOnly: z.boolean() }).strict().superRefine((input, context) => {
  if (input.type === "quick_public" && !input.passiveOnly) context.addIssue({ code: "custom", path: ["passiveOnly"], message: "Quick scans must remain passive." });
  if (input.type === "logged_in" && input.passiveOnly) context.addIssue({ code: "custom", path: ["passiveOnly"], message: "Logged-in checks require a verified, explicitly authorized scan." });
});

app.get("/api/projects/:projectId/testing", requireSession, asyncRoute(async (req, res) => {
  const projectId = objectIdSchema.parse(req.params.projectId);
  const project = await Project.findOne({ _id: projectId, ownerId: req.userId }).select("name verification testRecipe").lean();
  if (!project) { res.status(404).json({ error: "project_not_found" }); return; }
  const credentials = await TestCredential.find({ projectId, ownerId: req.userId }).sort({ role: 1 }).select("role label createdAt updatedAt").lean();
  res.json({ project: { name: project.name, verification: project.verification, recipe: project.testRecipe ?? null }, credentials: credentials.map((item) => ({ id: String(item._id), role: item.role, label: item.label, updatedAt: item.updatedAt })) });
}));

app.put("/api/projects/:projectId/testing/recipe", requireSession, asyncRoute(async (req, res) => {
  const projectId = objectIdSchema.parse(req.params.projectId);
  const recipe = testRecipeSchema.parse(req.body);
  const project = await Project.findOneAndUpdate({ _id: projectId, ownerId: req.userId, verification: "verified" }, { $set: { testRecipe: recipe } }, { new: true }).select("_id");
  if (!project) { const exists = await Project.exists({ _id: projectId, ownerId: req.userId }); res.status(exists ? 403 : 404).json({ error: exists ? "ownership_verification_required" : "project_not_found" }); return; }
  await AuditLog.create({ ownerId: req.userId, actorId: req.userId, action: "test_recipe.updated", targetType: "Project", targetId: projectId, metadata: { accountAPaths: recipe.accountAPaths.length, accountBPaths: recipe.accountBPaths.length, adminPaths: recipe.adminPaths.length } });
  res.json({ saved: true });
}));

app.post("/api/projects/:projectId/testing/credentials", requireSession, asyncRoute(async (req, res) => {
  const projectId = objectIdSchema.parse(req.params.projectId);
  const input = z.object({ role: z.enum(["account_a", "account_b", "admin"]), label: z.string().trim().min(1).max(80), username: z.string().min(1).max(254), password: z.string().min(1).max(1024) }).strict().parse(req.body);
  if (!env.CREDENTIAL_ENCRYPTION_KEY) { res.status(503).json({ error: "credential_encryption_unavailable" }); return; }
  const project = await Project.findOne({ _id: projectId, ownerId: req.userId }).select("verification");
  if (!project) { res.status(404).json({ error: "project_not_found" }); return; }
  if (project.verification !== "verified") { res.status(403).json({ error: "ownership_verification_required" }); return; }
  const encrypted = encryptCredential(JSON.stringify({ username: input.username, password: input.password }), env.CREDENTIAL_ENCRYPTION_KEY);
  const credential = await TestCredential.findOneAndUpdate({ ownerId: req.userId, projectId, role: input.role }, { $set: { label: input.label, ...encrypted } }, { new: true, upsert: true, setDefaultsOnInsert: true }).select("role label");
  await AuditLog.create({ ownerId: req.userId, actorId: req.userId, action: "test_credential.saved", targetType: "TestCredential", targetId: credential.id, metadata: { role: input.role } });
  res.status(201).json({ credential: { id: credential.id, role: credential.role, label: credential.label } });
}));

app.delete("/api/projects/:projectId/testing/credentials/:credentialId", requireSession, asyncRoute(async (req, res) => {
  const projectId = objectIdSchema.parse(req.params.projectId);
  const credentialId = objectIdSchema.parse(req.params.credentialId);
  const credential = await TestCredential.findOneAndDelete({ _id: credentialId, projectId, ownerId: req.userId }).select("role");
  if (!credential) { res.status(404).json({ error: "credential_not_found" }); return; }
  await AuditLog.create({ ownerId: req.userId, actorId: req.userId, action: "test_credential.deleted", targetType: "TestCredential", targetId: credentialId, metadata: { role: credential.role } });
  res.status(204).end();
}));

app.get("/api/projects/:projectId", requireSession, asyncRoute(async (req, res) => {
  const projectId = objectIdSchema.parse(req.params.projectId);
  const project = await Project.findOne({ _id: projectId, ownerId: req.userId }).select("name url verification verificationMethod verifiedAt createdAt").lean();
  if (!project) { res.status(404).json({ error: "project_not_found" }); return; }
  res.json({ project: { id: String(project._id), name: project.name, url: project.url, verification: project.verification, verificationMethod: project.verificationMethod ?? null, verifiedAt: project.verifiedAt ?? null, createdAt: project.createdAt } });
}));

app.post("/api/projects/:projectId/verification/challenge", requireSession, asyncRoute(async (req, res) => {
  const projectId = objectIdSchema.parse(req.params.projectId);
  const input = challengeSchema.parse(req.body);
  const project = await Project.findOne({ _id: projectId, ownerId: req.userId });
  if (!project) { res.status(404).json({ error: "project_not_found" }); return; }
  const domain = new URL(project.url).hostname;
  if (/^\[|^(?:\d{1,3}\.){3}\d{1,3}$/.test(domain)) { res.status(400).json({ error: "domain_verification_unavailable" }); return; }
  const token = randomBytes(24).toString("base64url");
  project.verification = "unverified";
  project.verificationMethod = input.method;
  project.verificationTokenHash = hash(token);
  project.verificationExpiresAt = new Date(Date.now() + 30 * 60 * 1000);
  project.verifiedAt = null;
  await project.save();
  const instructions = input.method === "dns_txt"
    ? { recordName: `_bug-meter.${domain}`, recordValue: token }
    : input.method === "well_known"
      ? { fileUrl: new URL(`/.well-known/bug-meter/${token}`, project.url).toString(), fileContents: token }
      : { pageUrl: project.url, metaTag: `<meta name="bug-meter-verification" content="${token}">` };
  res.status(201).json({ method: input.method, expiresAt: project.verificationExpiresAt, instructions });
}));

app.post("/api/projects/:projectId/verification/confirm", requireSession, asyncRoute(async (req, res) => {
  const projectId = objectIdSchema.parse(req.params.projectId);
  const input = z.object({ token: z.string().min(20).max(100) }).strict().parse(req.body);
  const project = await Project.findOne({ _id: projectId, ownerId: req.userId }).select("+verificationTokenHash");
  if (!project) { res.status(404).json({ error: "project_not_found" }); return; }
  if (!project.verificationTokenHash || !project.verificationExpiresAt || project.verificationExpiresAt <= new Date() || !project.verificationMethod) { res.status(409).json({ error: "verification_challenge_expired" }); return; }
  const tokenHash = project.verificationTokenHash;
  const suppliedHash = hash(input.token);
  const expected = Buffer.from(tokenHash, "hex");
  const supplied = Buffer.from(suppliedHash, "hex");
  const verified = expected.length === supplied.length && timingSafeEqual(expected, supplied) && await proveProjectOwnership(project.url, project.verificationMethod, input.token, { allowLocalTargets: env.NODE_ENV === "test" && env.ALLOW_LOCAL_SCAN_TARGETS });
  if (!verified) { res.status(422).json({ error: "verification_not_found" }); return; }
  project.verification = "verified";
  project.verifiedAt = new Date();
  project.verificationTokenHash = null;
  project.verificationExpiresAt = null;
  await project.save();
  await AuditLog.create({ ownerId: req.userId, actorId: req.userId, action: "project.verified", targetType: "Project", targetId: project.id, metadata: { method: project.verificationMethod } });
  res.json({ verification: "verified", verifiedAt: project.verifiedAt });
}));

app.post("/api/projects/:projectId/scans", requireSession, asyncRoute(async (req, res) => {
  const projectId = objectIdSchema.parse(req.params.projectId);
  const input = scanRequestSchema.parse(req.body);
  const project = await Project.findOne({ _id: projectId, ownerId: req.userId }).select("url verification testRecipe");
  if (!project) { res.status(404).json({ error: "project_not_found" }); return; }
  if (!input.passiveOnly && ((input.type !== "full_public" && input.type !== "logged_in") || project.verification !== "verified")) { res.status(403).json({ error: "ownership_verification_required" }); return; }
  if (input.type === "logged_in") {
    if (!env.CREDENTIAL_ENCRYPTION_KEY) { res.status(503).json({ error: "credential_encryption_unavailable" }); return; }
    if (!project.testRecipe) { res.status(409).json({ error: "test_recipe_required" }); return; }
    const [accountA, accountB] = await Promise.all([
      TestCredential.exists({ projectId, ownerId: req.userId, role: "account_a" }), TestCredential.exists({ projectId, ownerId: req.userId, role: "account_b" }),
    ]);
    if (!accountA || !accountB) { res.status(409).json({ error: "two_test_accounts_required" }); return; }
  }
  const localTargets = env.NODE_ENV === "test" && env.ALLOW_LOCAL_SCAN_TARGETS;
  await validatePublicUrl(project.url, { allowLocalTargets: localTargets });
  let usage;
  try { usage = await reserveScanSlot(req.userId); }
  catch (error) { if (respondWithPlanLimit(res, error)) return; throw error; }
  let scan;
  try { scan = await Scan.create({ ownerId: req.userId, projectId: project.id, type: input.type, passiveOnly: input.passiveOnly, maxPages: usage.limits.maxPagesPerScan, status: "queued", stage: "queued", scoringVersion: "phase5-v1", usageReservedAt: new Date() }); }
  catch (error) { await rollbackScanReservation(req.userId); throw error; }
  try {
    await getScanQueue().add("public-scan", { scanId: scan.id, projectId: project.id, ownerId: req.userId, url: project.url, type: input.type, passiveOnly: input.passiveOnly, maxPages: usage.limits.maxPagesPerScan }, { jobId: scan.id });
  } catch (error) {
    await releaseScanSlot(scan.id, req.userId, true);
    await Scan.updateOne({ _id: scan.id, ownerId: req.userId }, { $set: { status: "failed", stage: "queue_error", failureCode: "queue_unavailable", completedAt: new Date() } });
    throw error;
  }
  await AuditLog.create({ ownerId: req.userId, actorId: req.userId, action: "scan.created", targetType: "Scan", targetId: scan.id, metadata: { type: input.type, passiveOnly: input.passiveOnly } });
  res.status(202).json({ scan: { id: scan.id, status: scan.status, stage: scan.stage } });
}));

app.get("/api/projects/:projectId/scans", requireSession, asyncRoute(async (req, res) => {
  const projectId = objectIdSchema.parse(req.params.projectId);
  const exists = await Project.exists({ _id: projectId, ownerId: req.userId });
  if (!exists) { res.status(404).json({ error: "project_not_found" }); return; }
  const scans = await Scan.find({ projectId, ownerId: req.userId }).sort({ createdAt: -1 }).limit(50).select("status stage type createdAt startedAt completedAt failureCode checkResults scoring").lean();
  res.json({ scans: scans.map((scan) => ({ id: String(scan._id), status: scan.status, stage: scan.stage, type: scan.type, createdAt: scan.createdAt, startedAt: scan.startedAt ?? null, completedAt: scan.completedAt ?? null, failureCode: scan.failureCode ?? null, checkResults: scan.checkResults, scoring: scan.scoring ?? null })) });
}));

app.get("/api/scans/:scanId", requireSession, asyncRoute(async (req, res) => {
  const scanId = objectIdSchema.parse(req.params.scanId);
  const scan = await Scan.findOne({ _id: scanId, ownerId: req.userId }).select("projectId status stage type createdAt startedAt completedAt failureCode checkResults scoring").lean();
  if (!scan) { res.status(404).json({ error: "scan_not_found" }); return; }
  const issues = await Issue.find({ scanId, ownerId: req.userId }).sort({ severity: 1, createdAt: 1 }).lean();
  const evidence = await Evidence.find({ scanId, ownerId: req.userId, kind: "screenshot" }).sort({ pageUrl: 1, viewport: 1, screenshotKind: 1 }).select("pageUrl viewport screenshotKind").lean();
  res.json({ scan: { id: String(scan._id), projectId: String(scan.projectId), status: scan.status, stage: scan.stage, type: scan.type, createdAt: scan.createdAt, startedAt: scan.startedAt ?? null, completedAt: scan.completedAt ?? null, failureCode: scan.failureCode ?? null, checkResults: scan.checkResults, scoring: scan.scoring ?? null, issues: issues.map(publicIssueShape), screenshots: evidence.map((item) => ({ id: String(item._id), pageUrl: item.pageUrl, viewport: item.viewport, kind: item.screenshotKind, url: `/api/scans/${scanId}/evidence/${item._id}` })) } });
}));

app.get("/api/issues/:issueId", requireSession, asyncRoute(async (req, res) => {
  const issueId = objectIdSchema.parse(req.params.issueId);
  const issue = await Issue.findOne({ _id: issueId, ownerId: req.userId }).lean();
  if (!issue) { res.status(404).json({ error: "issue_not_found" }); return; }
  const scan = await Scan.findOne({ _id: issue.scanId, ownerId: req.userId }).select("projectId type scoringVersion").lean();
  if (!scan) { res.status(404).json({ error: "issue_not_found" }); return; }
  const evidence = await Evidence.find({ scanId: issue.scanId, ownerId: req.userId, kind: "screenshot", ...(issue.pageUrl ? { pageUrl: issue.pageUrl } : {}), ...(issue.viewport ? { viewport: issue.viewport } : {}) }).select("pageUrl viewport screenshotKind").lean();
  res.json({ issue: publicIssueShape(issue), scan: { id: String(issue.scanId), type: scan.type, scoringVersion: scan.scoringVersion }, screenshots: evidence.map((item) => ({ id: String(item._id), kind: item.screenshotKind, viewport: item.viewport, url: `/api/scans/${issue.scanId}/evidence/${item._id}` })) });
}));

app.get("/api/scans/:scanId/evidence/:evidenceId", requireSession, asyncRoute(async (req, res) => {
  const scanId = objectIdSchema.parse(req.params.scanId);
  const evidenceId = objectIdSchema.parse(req.params.evidenceId);
  const evidence = await Evidence.findOne({ _id: evidenceId, scanId, ownerId: req.userId, kind: "screenshot" }).select("storageKey");
  if (!evidence) { res.status(404).json({ error: "evidence_not_found" }); return; }
  const storage = getPrivateEvidenceStorage();
  if (!storage) { res.status(503).json({ error: "evidence_storage_unavailable" }); return; }
  const image = await storage.getEvidence(evidence.storageKey);
  res.set({ "Content-Type": image.contentType === "image/png" ? "image/png" : "application/octet-stream", "Cache-Control": "private, no-store", "X-Content-Type-Options": "nosniff", "Content-Disposition": "inline" }).send(image.bytes);
}));

app.get("/api/scans/:scanId/report.pdf", requireSession, asyncRoute(async (req, res) => {
  const scanId = objectIdSchema.parse(req.params.scanId);
  const scan = await Scan.findOne({ _id: scanId, ownerId: req.userId }).lean();
  if (!scan || !["completed", "partial"].includes(scan.status)) { res.status(scan ? 409 : 404).json({ error: scan ? "scan_not_ready" : "scan_not_found" }); return; }
  const [project, issues] = await Promise.all([
    Project.findOne({ _id: scan.projectId, ownerId: req.userId }).select("name url").lean(),
    Issue.find({ scanId, ownerId: req.userId }).sort({ severity: 1, category: 1 }).limit(100).lean(),
  ]);
  if (!project) { res.status(404).json({ error: "project_not_found" }); return; }
  const lines = [
    `Website: ${project.url}`, `Project: ${project.name}`, `Scan type: ${scan.type}`, `Status: ${scan.status}`, `Completed: ${scan.completedAt?.toISOString() ?? "Unknown"}`, `Scoring version: ${scan.scoringVersion}`,
    `Overall score: ${scan.scoring?.overallScore ?? "Insufficient data"} (${scan.scoring?.state ?? "not scored"})`,
    ...(scan.scoring?.categories ?? []).map((item: { category: string; score: number | null; coverage: number; state: string }) => `${item.category}: ${item.score === null ? item.state : `${item.score}/100`} · ${item.coverage}% coverage`),
    `Checks: ${scan.scoring?.counts?.pass ?? 0} pass, ${scan.scoring?.counts?.fail ?? 0} fail, ${scan.scoring?.counts?.warn ?? 0} warn, ${scan.scoring?.counts?.not_verified ?? 0} not verified`,
    "", "Issues",
    ...issues.flatMap((issue, index) => [`${index + 1}. [${issue.severity.toUpperCase()}] ${issue.checkId} — ${issue.category}`, `Page: ${issue.pageUrl ?? "Not recorded"}`, `Confidence: ${issue.confidence}`, `What happened: ${issue.explanation}`, `Evidence: ${issue.evidence ?? "Not recorded"}`, `Fix: ${issue.recommendedFix}`, `Developer prompt: ${issue.fixPrompt}`, ""]),
  ];
  const pdf = createPdfDocument("Bug Meter scan report", lines);
  await AuditLog.create({ ownerId: req.userId, actorId: req.userId, action: "report.downloaded", targetType: "Scan", targetId: scanId, metadata: { format: "pdf" } });
  res.set({ "Content-Type": "application/pdf", "Content-Disposition": `attachment; filename="bug-meter-${scanId}.pdf"`, "Cache-Control": "private, no-store", "X-Content-Type-Options": "nosniff" }).send(pdf);
}));

app.get("/api/scans/:scanId/compare/:otherScanId", requireSession, asyncRoute(async (req, res) => {
  const scanId = objectIdSchema.parse(req.params.scanId);
  const otherScanId = objectIdSchema.parse(req.params.otherScanId);
  if (scanId === otherScanId) { res.status(400).json({ error: "comparison_requires_two_scans" }); return; }
  const [current, previous] = await Promise.all([
    Scan.findOne({ _id: scanId, ownerId: req.userId }).select("projectId type passiveOnly scoringVersion scoring createdAt status").lean(),
    Scan.findOne({ _id: otherScanId, ownerId: req.userId }).select("projectId type passiveOnly scoringVersion scoring createdAt status").lean(),
  ]);
  if (!current || !previous) { res.status(404).json({ error: "scan_not_found" }); return; }
  if (String(current.projectId) !== String(previous.projectId)) { res.status(400).json({ error: "scans_must_share_project" }); return; }
  if (!["completed", "partial"].includes(current.status) || !["completed", "partial"].includes(previous.status)) { res.status(409).json({ error: "scans_not_ready_for_comparison" }); return; }
  const [currentIssues, previousIssues] = await Promise.all([
    Issue.find({ scanId, ownerId: req.userId }).lean(), Issue.find({ scanId: otherScanId, ownerId: req.userId }).lean(),
  ]);
  const issueChanges = compareIssueFingerprints(currentIssues, previousIssues);
  const compatible = current.scoringVersion === previous.scoringVersion && current.type === previous.type && current.passiveOnly === previous.passiveOnly;
  res.json({ comparison: { compatible, warning: compatible ? null : "These scans use different scoring versions or scan modes. Issue changes are shown, but score changes are not directly comparable.", current: { id: scanId, createdAt: current.createdAt, status: current.status, scoring: current.scoring }, previous: { id: otherScanId, createdAt: previous.createdAt, status: previous.status, scoring: previous.scoring }, added: issueChanges.added.map(publicIssueShape), fixed: issueChanges.fixed.map(publicIssueShape), remaining: issueChanges.remaining.map(publicIssueShape) } });
}));

app.post("/api/scans/:scanId/reports/share", requireSession, asyncRoute(async (req, res) => {
  const scanId = objectIdSchema.parse(req.params.scanId);
  const input = z.object({ expiresInDays: z.union([z.literal(1), z.literal(7), z.literal(30)]) }).strict().parse(req.body);
  const scan = await Scan.findOne({ _id: scanId, ownerId: req.userId }).select("status");
  if (!scan || !["completed", "partial"].includes(scan.status)) { res.status(scan ? 409 : 404).json({ error: scan ? "scan_not_ready" : "scan_not_found" }); return; }
  const activeShares = await Report.countDocuments({ scanId, ownerId: req.userId, revokedAt: null, expiresAt: { $gt: new Date() } });
  if (activeShares >= 5) { res.status(429).json({ error: "active_share_limit_reached" }); return; }
  const token = randomBytes(32).toString("base64url");
  const report = await Report.create({ ownerId: req.userId, scanId, shareTokenHash: hash(token), expiresAt: new Date(Date.now() + input.expiresInDays * 86400000) });
  await AuditLog.create({ ownerId: req.userId, actorId: req.userId, action: "report.shared", targetType: "Report", targetId: report.id, metadata: { expiresInDays: input.expiresInDays } });
  res.status(201).json({ report: { id: report.id, url: `${env.WEB_ORIGIN}/reports/shared/${token}`, expiresAt: report.expiresAt } });
}));

app.get("/api/scans/:scanId/reports", requireSession, asyncRoute(async (req, res) => {
  const scanId = objectIdSchema.parse(req.params.scanId);
  const exists = await Scan.exists({ _id: scanId, ownerId: req.userId });
  if (!exists) { res.status(404).json({ error: "scan_not_found" }); return; }
  const reports = await Report.find({ scanId, ownerId: req.userId }).sort({ createdAt: -1 }).select("expiresAt revokedAt createdAt").lean();
  res.json({ reports: reports.map((report) => ({ id: String(report._id), expiresAt: report.expiresAt ?? null, revokedAt: report.revokedAt ?? null, createdAt: report.createdAt, active: !report.revokedAt && Boolean(report.expiresAt && report.expiresAt > new Date()) })) });
}));

app.delete("/api/reports/:reportId/share", requireSession, asyncRoute(async (req, res) => {
  const reportId = objectIdSchema.parse(req.params.reportId);
  const report = await Report.findOneAndUpdate({ _id: reportId, ownerId: req.userId, revokedAt: null }, { $set: { revokedAt: new Date() } }, { new: true }).select("scanId");
  if (!report) { res.status(404).json({ error: "report_not_found" }); return; }
  await AuditLog.create({ ownerId: req.userId, actorId: req.userId, action: "report.revoked", targetType: "Report", targetId: reportId, metadata: {} });
  res.json({ revoked: true });
}));

app.get("/api/reports/shared/:token", asyncRoute(async (req, res) => {
  const token = z.string().regex(/^[A-Za-z0-9_-]{43}$/).parse(req.params.token);
  const report = await Report.findOne({ shareTokenHash: hash(token), revokedAt: null, expiresAt: { $gt: new Date() } }).select("scanId ownerId expiresAt").lean();
  if (!report) { res.status(404).json({ error: "share_link_unavailable" }); return; }
  const [scan, project, issues] = await Promise.all([
    Scan.findOne({ _id: report.scanId, ownerId: report.ownerId }).select("status type createdAt completedAt scoring scoringVersion").lean(),
    Scan.findOne({ _id: report.scanId, ownerId: report.ownerId }).then((item) => item ? Project.findOne({ _id: item.projectId, ownerId: report.ownerId }).select("name url").lean() : null),
    Issue.find({ scanId: report.scanId, ownerId: report.ownerId }).sort({ severity: 1, createdAt: 1 }).lean(),
  ]);
  if (!scan || !project) { res.status(404).json({ error: "share_link_unavailable" }); return; }
  res.set({ "Cache-Control": "private, no-store", "X-Robots-Tag": "noindex, nofollow", "Referrer-Policy": "no-referrer" });
  res.json({ report: { expiresAt: report.expiresAt, project: { name: project.name, url: project.url }, scan: { status: scan.status, type: scan.type, createdAt: scan.createdAt, completedAt: scan.completedAt, scoring: scan.scoring, scoringVersion: scan.scoringVersion }, issues: issues.map((issue) => redactSharedIssue(publicIssueShape(issue))) } });
}));

app.post("/api/scans/:scanId/cancel", requireSession, asyncRoute(async (req, res) => {
  const scanId = objectIdSchema.parse(req.params.scanId);
  z.object({}).strict().parse(req.body);
  const scan = await Scan.findOneAndUpdate({ _id: scanId, ownerId: req.userId, status: { $in: ["queued", "running"] } }, { $set: { cancelRequestedAt: new Date(), stage: "cancelling" } }, { new: true }).select("status stage");
  if (!scan) { res.status(409).json({ error: "scan_not_cancellable" }); return; }
  await AuditLog.create({ ownerId: req.userId, actorId: req.userId, action: "scan.cancel_requested", targetType: "Scan", targetId: scanId, metadata: {} });
  res.json({ status: scan.status, stage: scan.stage });
}));

app.get("/api/scans/:scanId/events", requireSession, asyncRoute(async (req, res) => {
  const scanId = objectIdSchema.parse(req.params.scanId);
  const initial = await Scan.findOne({ _id: scanId, ownerId: req.userId }).select("status stage").lean();
  if (!initial) { res.status(404).json({ error: "scan_not_found" }); return; }
  res.status(200).set({ "Content-Type": "text/event-stream", "Cache-Control": "no-cache", Connection: "keep-alive" });
  res.flushHeaders();
  let closed = false;
  req.on("close", () => { closed = true; });
  while (!closed) {
    const scan = await Scan.findOne({ _id: scanId, ownerId: req.userId }).select("status stage checkResults scoring failureCode completedAt").lean();
    if (!scan) break;
    res.write(`data: ${JSON.stringify({ status: scan.status, stage: scan.stage, checkResults: scan.checkResults, scoring: scan.scoring ?? null, failureCode: scan.failureCode ?? null, completedAt: scan.completedAt ?? null })}\n\n`);
    if (["completed", "partial", "failed", "cancelled"].includes(scan.status)) break;
    await new Promise((resolve) => setTimeout(resolve, 1000));
  }
  res.end();
}));

async function proveProjectOwnership(url: string, method: "dns_txt" | "well_known" | "meta_tag", token: string, options: { allowLocalTargets: boolean }): Promise<boolean> {
  const domain = new URL(url).hostname;
  if (method === "dns_txt") {
    try { return (await resolveTxt(`_bug-meter.${domain}`)).some((records) => records.join("") === token); } catch { return false; }
  }
  try {
    const target = method === "well_known" ? new URL(`/.well-known/bug-meter/${token}`, url).toString() : url;
    const response = await safeGet(target, { allowLocalTargets: options.allowLocalTargets, maxBytes: 500_000 });
    if (response.status !== 200) return false;
    const body = response.body.toString("utf8");
    if (method === "well_known") return body.trim() === token;
    const escaped = token.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    return new RegExp(`<meta\\b(?=[^>]*\\bname\\s*=\\s*["']bug-meter-verification["'])(?=[^>]*\\bcontent\\s*=\\s*["']${escaped}["'])[^>]*>`, "i").test(body);
  } catch { return false; }
}

function publicIssueShape(issue: {
  _id: unknown; scanId?: unknown; checkId: string; category: string; severity: string; confidence: string; pageUrl?: string | null; viewport?: number | null;
  selector?: string | null; boundingBox?: { x?: number | null; y?: number | null; width?: number | null; height?: number | null } | null; evidence?: string | null; explanation: string;
  recommendedFix: string; fixPrompt: string; fingerprint?: string;
}) {
  return { id: String(issue._id), ...(issue.scanId ? { scanId: String(issue.scanId) } : {}), checkId: issue.checkId, category: issue.category, severity: issue.severity, confidence: issue.confidence,
    pageUrl: issue.pageUrl ?? null, viewport: issue.viewport ?? null, selector: issue.selector ?? null, boundingBox: issue.boundingBox ?? null,
    evidence: issue.evidence ?? null, explanation: issue.explanation, recommendedFix: issue.recommendedFix, fixPrompt: issue.fixPrompt, fingerprint: issue.fingerprint ?? null };
}

app.use((error: unknown, _req: Request, res: Response, _next: NextFunction) => {
  if (error instanceof Error && "status" in error && error.status === 413) { res.status(413).json({ error: "upload_too_large" }); return; }
  if (error instanceof UnsafeDestinationError) { res.status(400).json({ error: "unsafe_destination" }); return; }
  if (error instanceof Error && error.name === "ZodError") { res.status(400).json({ error: "invalid_input" }); return; }
  if (error instanceof mongoose.Error.ValidationError) { res.status(400).json({ error: "invalid_input" }); return; }
  if (error instanceof mongoose.Error.CastError) { res.status(400).json({ error: "invalid_input" }); return; }
  if (error instanceof Error && "code" in error && error.code === 11000) { res.status(409).json({ error: "account_unavailable" }); return; }
  console.error("api_error", error instanceof Error ? error.name : "unknown");
  res.status(500).json({ error: "internal_error" });
});

async function createSession(userId: string, res: Response): Promise<void> {
  const token = randomBytes(32).toString("base64url");
  const now = new Date();
  await Session.create({ ownerId: userId, tokenHash: hash(token), expiresAt: new Date(now.getTime() + 7 * 86400000), lastSeenAt: now });
  res.cookie(sessionCookie, token, { httpOnly: true, secure: env.COOKIE_SECURE, sameSite: "strict", path: "/", maxAge: 7 * 86400000 });
}

function requireSession(req: Request, res: Response, next: NextFunction): void {
  const token: unknown = req.cookies[sessionCookie];
  if (typeof token !== "string") { res.status(401).json({ error: "unauthenticated" }); return; }
  void Session.findOne({ tokenHash: hash(token), expiresAt: { $gt: new Date() } }).select("ownerId").then((session) => {
    if (!session) { res.status(401).json({ error: "unauthenticated" }); return; }
    req.userId = String(session.ownerId);
    next();
  }).catch(next);
}

function requireAdmin(req: Request, res: Response, next: NextFunction): void {
  void User.findById(req.userId).select("role status").then((user) => {
    if (!user || user.status !== "active") { res.status(401).json({ error: "unauthenticated" }); return; }
    if (user.role !== "admin") { res.status(403).json({ error: "admin_required" }); return; }
    next();
  }).catch(next);
}

function asyncRoute(handler: (req: Request, res: Response) => Promise<void>) {
  return (req: Request, res: Response, next: NextFunction) => { void handler(req, res).catch(next); };
}

function respondWithPlanLimit(res: Response, error: unknown): boolean {
  if (!(error instanceof Error)) return false;
  if (error.message === "monthly_scan_limit") { res.status(429).json({ error: "monthly_scan_limit_reached" }); return true; }
  if (error.message === "scan_concurrency_limit") { res.status(429).json({ error: "concurrent_scan_limit_reached" }); return true; }
  if (error.message === "project_limit") { res.status(429).json({ error: "project_limit_reached" }); return true; }
  return false;
}

await mongoose.connect(env.MONGODB_URI);
app.listen(env.API_PORT, () => console.info(`Bug Meter API listening on ${env.API_PORT}`));
