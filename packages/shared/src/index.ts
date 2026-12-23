import { z } from "zod";

export const emailSchema = z.string().trim().email().max(254).transform((value) => value.toLowerCase());
export const passwordSchema = z.string().min(12).max(128);
export const websiteUrlSchema = z.string().url().max(2048).refine((raw) => {
  try {
    const url = new URL(raw);
    return (url.protocol === "http:" || url.protocol === "https:") && !url.username && !url.password;
  } catch { return false; }
}, "Use a valid HTTP or HTTPS URL without embedded credentials.");

export const signupSchema = z.object({ email: emailSchema, password: passwordSchema }).strict();
export const loginSchema = signupSchema;
export const createProjectSchema = z.object({ name: z.string().trim().min(1).max(100), url: websiteUrlSchema }).strict();
export type SignupInput = z.infer<typeof signupSchema>;
export type LoginInput = z.infer<typeof loginSchema>;
export type CreateProjectInput = z.infer<typeof createProjectSchema>;

export const PLAN_LIMITS = {
  free: { scansPerMonth: 10, maxProjects: 3, maxPagesPerScan: 5, maxConcurrentScans: 1 },
  pro: { scansPerMonth: 100, maxProjects: 25, maxPagesPerScan: 25, maxConcurrentScans: 3 },
  agency: { scansPerMonth: 500, maxProjects: 100, maxPagesPerScan: 50, maxConcurrentScans: 10 },
} as const;
export type PlanName = keyof typeof PLAN_LIMITS;
export type PlanLimitKey = keyof (typeof PLAN_LIMITS)[PlanName];
export type PlanGate = "allowed" | "monthly_scan_limit" | "concurrency_limit";
export function checkScanPlanGate(plan: PlanName, scansUsed: number, activeScans: number): PlanGate {
  if (scansUsed >= PLAN_LIMITS[plan].scansPerMonth) return "monthly_scan_limit";
  if (activeScans >= PLAN_LIMITS[plan].maxConcurrentScans) return "concurrency_limit";
  return "allowed";
}

