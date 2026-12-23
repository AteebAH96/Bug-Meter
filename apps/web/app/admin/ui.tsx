"use client";

import { useEffect, useState } from "react";
import { useRouter } from "next/navigation";

const api = process.env.NEXT_PUBLIC_API_ORIGIN ?? "http://localhost:4000";
type Plan = "free" | "pro" | "agency";
type User = { id: string; email: string; role: "user" | "admin"; status: string; plan: Plan; scansUsed: number; activeScans: number; projectsUsed: number };
type Scan = { id: string; ownerId: string; projectId: string; type: string; status: string; stage: string; createdAt: string; failureCode: string | null; score: number | null };
type Project = { id: string; ownerId: string; name: string; url: string; verification: string; createdAt: string };
type Overview = { totals: { users: number; projects: number; scans: number; activeScans: number }; scans: Scan[] };
async function csrfToken() { const response = await fetch(`${api}/api/auth/csrf`, { credentials: "include" }); const data = await response.json() as { csrfToken?: string }; if (!response.ok || !data.csrfToken) throw new Error("Secure request could not start."); return data.csrfToken; }

export function AdminDashboard() {
  const router = useRouter();
  const [overview, setOverview] = useState<Overview | null>(null);
  const [users, setUsers] = useState<User[]>([]);
  const [projects, setProjects] = useState<Project[]>([]);
  const [selectedPlans, setSelectedPlans] = useState<Record<string, Plan>>({});
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [busyId, setBusyId] = useState("");
  async function load() {
    const responses = await Promise.all([fetch(`${api}/api/admin/overview`, { credentials: "include", cache: "no-store" }), fetch(`${api}/api/admin/users?limit=100`, { credentials: "include", cache: "no-store" }), fetch(`${api}/api/admin/projects?limit=100`, { credentials: "include", cache: "no-store" })]);
    if (responses[0]?.status === 401) { router.replace("/login"); return; }
    if (responses.some((response) => response.status === 403)) { setError("This page is available to Bug Meter administrators only."); return; }
    const [summary, userData, projectData] = await Promise.all([responses[0]?.json() as Promise<Overview>, responses[1]?.json() as Promise<{ users: User[] }>, responses[2]?.json() as Promise<{ projects: Project[] }>]);
    if (!responses.every((response) => response.ok) || !summary || !userData || !projectData) throw new Error("Admin data could not be loaded.");
    setOverview(summary); setUsers(userData.users); setProjects(projectData.projects); setSelectedPlans(Object.fromEntries(userData.users.map((user) => [user.id, user.plan])));
  }
  useEffect(() => { void load().catch((reason: unknown) => setError(reason instanceof Error ? reason.message : "Admin data could not be loaded.")); }, []);
  async function assignPlan(user: User) {
    setBusyId(user.id); setError(""); setNotice("");
    try { const token = await csrfToken(); const response = await fetch(`${api}/api/admin/users/${user.id}/plan`, { method: "PATCH", credentials: "include", headers: { "Content-Type": "application/json", "X-CSRF-Token": token }, body: JSON.stringify({ plan: selectedPlans[user.id] }) }); const data = await response.json() as { error?: string }; if (!response.ok) throw new Error(data.error === "admin_required" ? "Admin authorization is required." : "Plan assignment failed."); setNotice(`Plan updated for ${user.email}.`); await load(); }
    catch (reason) { setError(reason instanceof Error ? reason.message : "Plan assignment failed."); } finally { setBusyId(""); }
  }
  return <section className="mt-12"><p className="text-sm font-semibold uppercase tracking-widest text-emerald-800">Administration</p><h1 className="mt-2 text-4xl font-semibold tracking-tight">Admin dashboard</h1><p className="mt-3 text-slate-600">User access, plan assignments, scan activity and failures.</p>{error && <p role="alert" className="mt-5 rounded-xl bg-red-50 p-4 text-sm text-red-800">{error}</p>}{notice && <p role="status" className="mt-5 rounded-xl bg-emerald-50 p-4 text-sm text-emerald-900">{notice}</p>}
    {!error && <>
    {overview && <div className="mt-6 grid gap-3 sm:grid-cols-2 lg:grid-cols-4">{Object.entries(overview.totals).map(([label, value]) => <article key={label} className="rounded-2xl border border-emerald-950/10 bg-white p-4"><p className="text-xs font-semibold uppercase tracking-wider text-slate-500">{label.replaceAll(/([A-Z])/g, " $1")}</p><p className="mt-2 text-2xl font-semibold">{value}</p></article>)}</div>}
    <section className="mt-8 rounded-3xl border border-emerald-950/10 bg-white p-5"><h2 className="text-xl font-semibold">Users and plans</h2><p className="mt-1 text-sm text-slate-600">Plan changes are audited and take effect immediately. Monthly scan use is retained.</p><div className="mt-4 overflow-x-auto"><table className="w-full min-w-[750px] text-left text-sm"><thead className="text-xs uppercase tracking-wider text-slate-500"><tr><th className="pb-3">User</th><th className="pb-3">Role / status</th><th className="pb-3">Usage</th><th className="pb-3">Plan</th><th className="pb-3">Action</th></tr></thead><tbody className="divide-y divide-slate-100">{users.map((user) => <tr key={user.id}><td className="py-3 font-medium">{user.email}</td><td className="py-3 capitalize text-slate-600">{user.role} · {user.status}</td><td className="py-3 text-slate-600">{user.scansUsed} scans · {user.activeScans} active · {user.projectsUsed} projects</td><td className="py-3"><select aria-label={`Plan for ${user.email}`} className="rounded-lg border border-slate-300 px-2 py-1.5" value={selectedPlans[user.id] ?? user.plan} onChange={(event) => setSelectedPlans((current) => ({ ...current, [user.id]: event.target.value as Plan }))}><option value="free">Free</option><option value="pro">Pro</option><option value="agency">Agency</option></select></td><td className="py-3"><button disabled={busyId === user.id || (selectedPlans[user.id] ?? user.plan) === user.plan} onClick={() => void assignPlan(user)} className="rounded-full bg-emerald-800 px-3 py-1.5 text-xs font-semibold text-white disabled:opacity-50">{busyId === user.id ? "Saving…" : "Assign"}</button></td></tr>)}</tbody></table></div></section>
    <section className="mt-5 rounded-3xl border border-emerald-950/10 bg-white p-5"><h2 className="text-xl font-semibold">Projects</h2><div className="mt-4 overflow-x-auto"><table className="w-full min-w-[650px] text-left text-sm"><thead className="text-xs uppercase tracking-wider text-slate-500"><tr><th className="pb-3">Project</th><th className="pb-3">Owner</th><th className="pb-3">Address</th><th className="pb-3">Verification</th></tr></thead><tbody className="divide-y divide-slate-100">{projects.map((project) => <tr key={project.id}><td className="py-3 font-medium">{project.name}</td><td className="py-3 font-mono text-xs">{project.ownerId.slice(0, 12)}</td><td className="py-3 break-all">{project.url}</td><td className="py-3 capitalize">{project.verification}</td></tr>)}</tbody></table></div>{projects.length === 0 && <p className="text-sm text-slate-600">No projects yet.</p>}</section>
    {overview && <section className="mt-5 rounded-3xl border border-emerald-950/10 bg-white p-5"><h2 className="text-xl font-semibold">Recent scans</h2><div className="mt-4 overflow-x-auto"><table className="w-full min-w-[700px] text-left text-sm"><thead className="text-xs uppercase tracking-wider text-slate-500"><tr><th className="pb-3">Scan</th><th className="pb-3">Owner</th><th className="pb-3">Type</th><th className="pb-3">Status</th><th className="pb-3">Score / failure</th></tr></thead><tbody className="divide-y divide-slate-100">{overview.scans.map((scan) => <tr key={scan.id}><td className="py-3 font-mono text-xs">{scan.id.slice(0, 12)}</td><td className="py-3 font-mono text-xs">{scan.ownerId.slice(0, 12)}</td><td className="py-3">{scan.type.replaceAll("_", " ")}</td><td className="py-3 capitalize">{scan.status} · {scan.stage.replaceAll("_", " ")}</td><td className="py-3">{scan.failureCode ?? scan.score ?? "—"}</td></tr>)}</tbody></table></div></section>}
    </>}
  </section>;
}
