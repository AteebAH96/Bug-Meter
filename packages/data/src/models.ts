import mongoose, { type InferSchemaType, type Model, type Schema as MongooseSchema } from "mongoose";

const { Schema, model, models } = mongoose;

function getModel<S extends MongooseSchema>(name: string, schema: S): Model<InferSchemaType<S>> {
  return (models[name] as Model<InferSchemaType<S>> | undefined) ?? model<InferSchemaType<S>>(name, schema);
}

const owned = { ownerId: { type: Schema.Types.ObjectId, ref: "User", required: true, index: true } } as const;

const userSchema = new Schema({
  email: { type: String, required: true, unique: true, lowercase: true, trim: true, maxlength: 254 },
  passwordHash: { type: String, required: true, select: false },
  role: { type: String, enum: ["user", "admin"], default: "user", required: true },
  emailVerifiedAt: { type: Date, default: null },
  status: { type: String, enum: ["active", "locked", "deleted"], default: "active", index: true },
}, { timestamps: true, strict: "throw" });

const sessionSchema = new Schema({ ...owned,
  tokenHash: { type: String, required: true, unique: true, select: false },
  expiresAt: { type: Date, required: true, index: { expires: 0 } },
  lastSeenAt: { type: Date, required: true },
}, { timestamps: true, strict: "throw" });
sessionSchema.index({ ownerId: 1, expiresAt: 1 });

const projectSchema = new Schema({ ...owned,
  name: { type: String, required: true, trim: true, maxlength: 100 },
  url: { type: String, required: true, maxlength: 2048 },
  verification: { type: String, enum: ["unverified", "verified"], default: "unverified", index: true },
  verificationMethod: { type: String, enum: ["dns_txt", "well_known", "meta_tag"] },
  verificationTokenHash: { type: String, select: false },
  verificationExpiresAt: Date,
  verifiedAt: Date,
  testRecipe: { type: new Schema({ loginPagePath: { type: String, required: true }, loginSubmitPath: { type: String, required: true }, usernameSelector: { type: String, required: true }, passwordSelector: { type: String, required: true }, submitSelector: { type: String, required: true }, accountAPaths: { type: [String], default: [] }, accountBPaths: { type: [String], default: [] }, adminPaths: { type: [String], default: [] }, logoutPath: String }, { _id: false, strict: "throw" }), default: null },
}, { timestamps: true, strict: "throw" });
projectSchema.index({ ownerId: 1, createdAt: -1 });

const scanSchema = new Schema({ ...owned,
  projectId: { type: Schema.Types.ObjectId, ref: "Project", required: true, index: true },
  type: { type: String, enum: ["quick_public", "full_public", "logged_in", "code"], required: true },
  codeSource: { type: Schema.Types.Mixed, select: false },
  usageReservedAt: Date,
  usageReleasedAt: Date,
  passiveOnly: { type: Boolean, default: true, required: true },
  maxPages: { type: Number, min: 1, max: 50 },
  status: { type: String, enum: ["queued", "running", "completed", "partial", "failed", "cancelled"], default: "queued", index: true },
  stage: { type: String, default: "queued" },
  cancelRequestedAt: Date,
  scoringVersion: { type: String, required: true, default: "1" },
  scoring: { type: Schema.Types.Mixed, default: null },
  checkResults: { type: [{ checkId: { type: String, required: true }, status: { type: String, enum: ["pass", "fail", "warn", "not_verified", "not_applicable"], required: true }, reason: String, evidence: String, details: { type: [String], default: [] }, viewport: Number }], default: [] },
  startedAt: Date, completedAt: Date, failureCode: String,
}, { timestamps: true, strict: "throw" });
scanSchema.index({ ownerId: 1, status: 1, createdAt: -1 });

const scanPageSchema = new Schema({ ...owned,
  scanId: { type: Schema.Types.ObjectId, ref: "Scan", required: true, index: true },
  projectId: { type: Schema.Types.ObjectId, ref: "Project", required: true, index: true },
  url: { type: String, required: true }, statusCode: Number, title: String, capturedAt: Date,
}, { timestamps: true, strict: "throw" });
scanPageSchema.index({ ownerId: 1, scanId: 1, url: 1 }, { unique: true });

const issueSchema = new Schema({ ...owned,
  scanId: { type: Schema.Types.ObjectId, ref: "Scan", required: true, index: true },
  checkId: { type: String, required: true }, category: { type: String, required: true },
  severity: { type: String, enum: ["critical", "high", "medium", "low"], required: true },
  confidence: { type: String, enum: ["confirmed", "likely", "heuristic"], required: true },
  pageUrl: String, viewport: Number, selector: String,
  boundingBox: { x: Number, y: Number, width: Number, height: Number },
  evidence: String, explanation: { type: String, required: true },
  recommendedFix: { type: String, required: true }, fixPrompt: { type: String, required: true },
  fingerprint: { type: String, required: true, index: true },
}, { timestamps: true, strict: "throw" });
issueSchema.index({ ownerId: 1, scanId: 1, fingerprint: 1 }, { unique: true });

const evidenceSchema = new Schema({ ...owned,
  scanId: { type: Schema.Types.ObjectId, ref: "Scan", required: true, index: true },
  issueId: { type: Schema.Types.ObjectId, ref: "Issue" }, kind: { type: String, enum: ["screenshot", "trace", "response", "text"], required: true },
  storageKey: { type: String, required: true }, pageUrl: String, viewport: Number, screenshotKind: { type: String, enum: ["viewport", "full_page"] }, expiresAt: Date,
}, { timestamps: true, strict: "throw" });

const testCredentialSchema = new Schema({ ...owned,
  projectId: { type: Schema.Types.ObjectId, ref: "Project", required: true, index: true },
  role: { type: String, enum: ["account_a", "account_b", "admin"], required: true },
  label: { type: String, required: true, maxlength: 80 }, ciphertext: { type: String, required: true, select: false },
  nonce: { type: String, required: true, select: false }, authTag: { type: String, required: true, select: false },
}, { timestamps: true, strict: "throw" });
testCredentialSchema.index({ ownerId: 1, projectId: 1, role: 1 }, { unique: true });

const githubConnectionSchema = new Schema({ ...owned,
  installationId: { type: String, required: true }, accountLogin: { type: String, required: true },
  repositoryIds: { type: [String], default: [] }, tokenCiphertext: { type: String, required: true, select: false },
}, { timestamps: true, strict: "throw" });

const reportSchema = new Schema({ ...owned,
  scanId: { type: Schema.Types.ObjectId, ref: "Scan", required: true, index: true },
  shareTokenHash: { type: String, select: false }, expiresAt: Date, revokedAt: Date,
  storageKey: String,
}, { timestamps: true, strict: "throw" });
reportSchema.index({ shareTokenHash: 1 }, { unique: true, sparse: true });
reportSchema.index({ ownerId: 1, scanId: 1, expiresAt: 1, revokedAt: 1 });

const subscriptionSchema = new Schema({ ownerId: { type: Schema.Types.ObjectId, ref: "User", required: true },
  plan: { type: String, enum: ["free", "pro", "agency"], default: "free" },
  scansUsed: { type: Number, default: 0, min: 0 }, activeScans: { type: Number, default: 0, min: 0 }, projectsUsed: { type: Number, default: 0, min: 0 }, periodStart: { type: Date, required: true },
  periodEnd: { type: Date, required: true },
}, { timestamps: true, strict: "throw" });
subscriptionSchema.index({ ownerId: 1 }, { unique: true, name: "ownerId_unique" });

const auditLogSchema = new Schema({ ...owned,
  actorId: { type: Schema.Types.ObjectId, ref: "User", required: true },
  action: { type: String, required: true }, targetType: { type: String, required: true }, targetId: String,
  metadata: { type: Schema.Types.Mixed, default: {} },
}, { timestamps: true, strict: "throw" });
auditLogSchema.index({ ownerId: 1, createdAt: -1 });

export const User = getModel("User", userSchema);
export const Session = getModel("Session", sessionSchema);
export const Project = getModel("Project", projectSchema);
export const Scan = getModel("Scan", scanSchema);
export const ScanPage = getModel("ScanPage", scanPageSchema);
export const Issue = getModel("Issue", issueSchema);
export const Evidence = getModel("Evidence", evidenceSchema);
export const TestCredential = getModel("TestCredential", testCredentialSchema);
export const GitHubConnection = getModel("GitHubConnection", githubConnectionSchema);
export const Report = getModel("Report", reportSchema);
export const Subscription = getModel("Subscription", subscriptionSchema);
export const AuditLog = getModel("AuditLog", auditLogSchema);

export type UserDocument = InferSchemaType<typeof userSchema>;
