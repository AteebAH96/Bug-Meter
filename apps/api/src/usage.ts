import { PLAN_LIMITS, type PlanName } from "@bug-meter/shared";
import { Project, Scan, Subscription } from "@bug-meter/data/models";

export type UsageError = "monthly_scan_limit" | "scan_concurrency_limit" | "project_limit";
export type PlanSnapshot = { plan: PlanName; limits: (typeof PLAN_LIMITS)[PlanName]; scansUsed: number; activeScans: number; projectsUsed: number; periodStart: Date; periodEnd: Date };

export async function getPlanSnapshot(ownerId: string): Promise<PlanSnapshot> {
  const now = new Date();
  const existing = await Subscription.findOne({ ownerId });
  if (!existing) {
    const projectsUsed = await Project.countDocuments({ ownerId });
    try {
      await Subscription.create({ ownerId, plan: "free", scansUsed: 0, activeScans: 0, projectsUsed, periodStart: now, periodEnd: nextPeriod(now) });
    } catch (error) { if (!(error instanceof Error && "code" in error && error.code === 11000)) throw error; }
  }
  await Subscription.updateOne({ ownerId, activeScans: { $exists: false } }, { $set: { activeScans: 0 } });
  await Subscription.updateOne({ ownerId, projectsUsed: { $exists: false } }, { $set: { projectsUsed: await Project.countDocuments({ ownerId }) } });
  let subscription = await Subscription.findOne({ ownerId });
  if (!subscription) throw new Error("subscription_unavailable");
  if (subscription.periodEnd <= now) {
    const expiredPeriodEnd = subscription.periodEnd;
    let periodStart = expiredPeriodEnd;
    let periodEnd = nextPeriod(periodStart);
    while (periodEnd <= now) { periodStart = periodEnd; periodEnd = nextPeriod(periodEnd); }
    subscription = await Subscription.findOneAndUpdate({ _id: subscription._id, periodEnd: expiredPeriodEnd }, { $set: { periodStart, periodEnd, scansUsed: 0 } }, { new: true }) ?? await Subscription.findOne({ ownerId });
    if (!subscription) throw new Error("subscription_unavailable");
  }
  const projectsUsed = await Project.countDocuments({ ownerId });
  const plan = subscription.plan as PlanName;
  return { plan, limits: PLAN_LIMITS[plan], scansUsed: subscription.scansUsed, activeScans: subscription.activeScans ?? 0, projectsUsed, periodStart: subscription.periodStart, periodEnd: subscription.periodEnd };
}

export async function reserveScanSlot(ownerId: string): Promise<PlanSnapshot> {
  const snapshot = await getPlanSnapshot(ownerId);
  const updated = await Subscription.findOneAndUpdate({ ownerId, scansUsed: { $lt: snapshot.limits.scansPerMonth }, activeScans: { $lt: snapshot.limits.maxConcurrentScans } }, { $inc: { scansUsed: 1, activeScans: 1 } }, { new: true });
  if (updated) return { ...snapshot, scansUsed: updated.scansUsed, activeScans: updated.activeScans };
  const latest = await Subscription.findOne({ ownerId }).select("plan scansUsed activeScans");
  if (latest && latest.scansUsed >= PLAN_LIMITS[latest.plan as PlanName].scansPerMonth) throw new Error("monthly_scan_limit");
  throw new Error("scan_concurrency_limit");
}

export async function reserveProjectSlot(ownerId: string): Promise<void> {
  const snapshot = await getPlanSnapshot(ownerId);
  const updated = await Subscription.findOneAndUpdate({ ownerId, projectsUsed: { $lt: snapshot.limits.maxProjects } }, { $inc: { projectsUsed: 1 } }, { new: true });
  if (!updated) throw new Error("project_limit");
}

export async function releaseProjectReservation(ownerId: string): Promise<void> {
  await Subscription.updateOne({ ownerId, projectsUsed: { $gt: 0 } }, { $inc: { projectsUsed: -1 } });
}

export async function releaseScanSlot(scanId: string, ownerId: string, refundUsage = false): Promise<void> {
  const scan = await Scan.findOneAndUpdate({ _id: scanId, ownerId, usageReservedAt: { $exists: true }, usageReleasedAt: { $exists: false } }, { $set: { usageReleasedAt: new Date() } }, { new: true }).select("_id");
  if (scan) await Subscription.updateOne({ ownerId, activeScans: { $gt: 0 }, ...(refundUsage ? { scansUsed: { $gt: 0 } } : {}) }, { $inc: { activeScans: -1, ...(refundUsage ? { scansUsed: -1 } : {}) } });
}

export async function rollbackScanReservation(ownerId: string): Promise<void> {
  await Subscription.updateOne({ ownerId, scansUsed: { $gt: 0 }, activeScans: { $gt: 0 } }, { $inc: { scansUsed: -1, activeScans: -1 } });
}

function nextPeriod(from: Date): Date { const next = new Date(from); next.setUTCDate(next.getUTCDate() + 30); return next; }
