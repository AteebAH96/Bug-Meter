"use client";

import { FormEvent, useEffect, useState } from "react";
import { useRouter } from "next/navigation";

type Project = { id: string; name: string; url: string; verification: "unverified" | "verified"; createdAt: string };
type Scan = { id: string; status: string; stage: string; createdAt: string; failureCode: string | null };
type PlanUsage = { plan: "free" | "pro" | "agency"; limits: { scansPerMonth: number; maxProjects: number; maxPagesPerScan: number; maxConcurrentScans: number }; usage: { scansUsed: number; scansRemaining: number; activeScans: number; projectsUsed: number }; periodEnd: string; billing: "manual_admin_assignment" };
const api = process.env.NEXT_PUBLIC_API_ORIGIN ?? "http://localhost:4000";

async function csrfToken(): Promise<string> {
  const response = await fetch(`${api}/api/auth/csrf`, { credentials: "include" });
  const data = await response.json() as { csrfToken?: string };
  if (!response.ok || !data.csrfToken) throw new Error("Secure request could not start.");
  return data.csrfToken;
}

export function Dashboard() {
  const router = useRouter();
  const [projects, setProjects] = useState<Project[]>([]);
  const [scans, setScans] = useState<Record<string, Scan[]>>({});
  const [name, setName] = useState("");
  const [url, setUrl] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [challenge, setChallenge] = useState<{ projectId: string; recordName: string; recordValue: string } | null>(null);
  const [plan, setPlan] = useState<PlanUsage | null>(null);

  async function load() {
    try {
      const response = await fetch(`${api}/api/projects?limit=100`, { credentials: "include", cache: "no-store" });
      if (response.status === 401) { router.replace("/login"); return; }
      const data = await response.json() as { projects?: Project[] };
      if (!response.ok) throw new Error("Could not load your projects.");
      setProjects(data.projects ?? []);
      const planResponse = await fetch(`${api}/api/account/plan`, { credentials: "include", cache: "no-store" });
      if (planResponse.ok) setPlan(await planResponse.json() as PlanUsage);
      const entries = await Promise.all((data.projects ?? []).map(async (project) => {
        const scansResponse = await fetch(`${api}/api/projects/${project.id}/scans`, { credentials: "include", cache: "no-store" });
        const scanData = await scansResponse.json() as { scans?: Scan[] };
        return [project.id, scanData.scans ?? []] as const;
      }));
      setScans(Object.fromEntries(entries));
    } catch { setError("Bug Meter could not load your projects. Check the API connection and try again."); }
  }

  useEffect(() => { void load(); }, []);

  async function createProject(event: FormEvent<HTMLFormElement>) {
    event.preventDefault(); setBusy(true); setError("");
    try {
      const token = await csrfToken();
      const response = await fetch(`${api}/api/projects`, { method: "POST", credentials: "include", headers: { "Content-Type": "application/json", "X-CSRF-Token": token }, body: JSON.stringify({ name, url }) });
      if (!response.ok) throw new Error("Check the project name and website address.");
      setName(""); setUrl(""); await load();
    } catch (reason) { setError(reason instanceof Error ? reason.message : "Project could not be created."); }
    finally { setBusy(false); }
  }

  async function startScan(project: Project, passiveOnly = true) {
    setBusy(true); setError("");
    try {
      const token = await csrfToken();
      const response = await fetch(`${api}/api/projects/${project.id}/scans`, { method: "POST", credentials: "include", headers: { "Content-Type": "application/json", "X-CSRF-Token": token }, body: JSON.stringify(passiveOnly ? { type: "quick_public", passiveOnly: true } : { type: "full_public", passiveOnly: false }) });
      const data = await response.json() as { scan?: { id: string }; error?: string };
      if (!response.ok || !data.scan) throw new Error(data.error === "ownership_verification_required" ? "Verify ownership before running active security checks." : data.error === "unsafe_destination" ? "This website address cannot be scanned from Bug Meter." : "Scan could not be started. Check that the website address is public and try again.");
      router.push(`/scans/${data.scan.id}`);
    } catch (reason) { setError(reason instanceof Error ? reason.message : "Scan could not be started."); }
    finally { setBusy(false); }
  }

  async function requestDnsChallenge(project: Project) {
    setBusy(true); setError("");
    try {
      const token = await csrfToken();
      const response = await fetch(`${api}/api/projects/${project.id}/verification/challenge`, { method: "POST", credentials: "include", headers: { "Content-Type": "application/json", "X-CSRF-Token": token }, body: JSON.stringify({ method: "dns_txt" }) });
      const data = await response.json() as { instructions?: { recordName: string; recordValue: string } };
      if (!response.ok || !data.instructions) throw new Error("Could not create an ownership check.");
      setChallenge({ projectId: project.id, ...data.instructions });
    } catch (reason) { setError(reason instanceof Error ? reason.message : "Could not create an ownership check."); }
    finally { setBusy(false); }
  }

  async function confirmDns(project: Project, tokenValue: string) {
    setBusy(true); setError("");
    try {
      const csrf = await csrfToken();
      const response = await fetch(`${api}/api/projects/${project.id}/verification/confirm`, { method: "POST", credentials: "include", headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf }, body: JSON.stringify({ token: tokenValue }) });
      if (!response.ok) throw new Error("Bug Meter could not find that DNS record yet. DNS changes can take time to appear.");
      setChallenge(null); await load();
    } catch (reason) { setError(reason instanceof Error ? reason.message : "Ownership check failed."); }
    finally { setBusy(false); }
  }

  return <section className="mt-14">
    <p className="text-sm font-semibold uppercase tracking-widest text-emerald-800">Your workspace</p>
    <h1 className="mt-3 text-4xl font-semibold tracking-tight">Projects</h1>
    <p className="mt-4 max-w-xl leading-7 text-slate-600">Add a public website for a safe, read-only check. Bug Meter never submits forms or changes data in a public scan.</p>
    {plan && <aside className="mt-6 flex flex-wrap items-center justify-between gap-4 rounded-2xl border border-emerald-950/10 bg-white p-4"><div><p className="text-xs font-semibold uppercase tracking-wider text-emerald-800">{plan.plan} plan · manual assignment</p><p className="mt-1 text-sm text-slate-600">{plan.usage.scansRemaining} scans left this period · {plan.usage.projectsUsed}/{plan.limits.maxProjects} projects · {plan.usage.activeScans}/{plan.limits.maxConcurrentScans} active scans</p></div><a href="/pricing" className="text-sm font-semibold text-emerald-800">View plans</a></aside>}
    <form onSubmit={(event) => void createProject(event)} className="mt-8 grid gap-3 rounded-3xl border border-emerald-950/10 bg-white p-5 sm:grid-cols-[1fr_2fr_auto] sm:items-end">
      <label className="grid gap-2 text-sm">Project name<input required maxLength={100} value={name} onChange={(event) => setName(event.target.value)} placeholder="My website" className="rounded-xl border border-slate-300 px-4 py-3" /></label>
      <label className="grid gap-2 text-sm">Website address<input required type="url" value={url} onChange={(event) => setUrl(event.target.value)} placeholder="https://example.com" className="rounded-xl border border-slate-300 px-4 py-3" /></label>
      <button disabled={busy || Boolean(plan && plan.usage.projectsUsed >= plan.limits.maxProjects)} className="rounded-full bg-emerald-800 px-5 py-3 text-sm font-semibold text-white disabled:opacity-60">Add project</button>
    </form>
    {error && <p role="alert" className="mt-4 rounded-xl bg-red-50 px-4 py-3 text-sm text-red-800">{error}</p>}
    {challenge && <div className="mt-5 rounded-2xl border border-emerald-900/15 bg-emerald-50 p-5"><h2 className="font-semibold">Confirm domain ownership</h2><p className="mt-2 text-sm text-slate-700">Add this DNS TXT record to your domain:</p><dl className="mt-3 grid gap-2 text-sm sm:grid-cols-2"><div><dt className="text-slate-500">Record name</dt><dd className="font-mono">{challenge.recordName}</dd></div><div><dt className="text-slate-500">Record value</dt><dd className="break-all font-mono">{challenge.recordValue}</dd></div></dl><button disabled={busy} onClick={() => { const project = projects.find((item) => item.id === challenge.projectId); if (project) void confirmDns(project, challenge.recordValue); }} className="mt-4 rounded-full border border-emerald-900/20 px-4 py-2 text-sm font-semibold">Check DNS record</button></div>}
    {projects.length === 0 ? <div className="mt-8 rounded-3xl border border-dashed border-slate-300 px-6 py-14 text-center"><h2 className="text-lg font-semibold">No projects yet</h2><p className="mt-2 text-sm text-slate-600">Add a website address above to get started.</p></div> : <div className="mt-7 grid gap-4">{projects.map((project) => <article key={project.id} className="rounded-3xl border border-emerald-950/10 bg-white p-5 sm:p-6"><div className="flex flex-wrap items-start justify-between gap-4"><div><h2 className="text-lg font-semibold">{project.name}</h2><p className="mt-1 break-all text-sm text-slate-600">{project.url}</p></div><span className={`rounded-full px-3 py-1 text-xs font-semibold ${project.verification === "verified" ? "bg-emerald-100 text-emerald-900" : "bg-slate-100 text-slate-600"}`}>{project.verification === "verified" ? "Ownership verified" : "Public checks only"}</span></div><div className="mt-5 flex flex-wrap gap-2"><button disabled={busy} onClick={() => void startScan(project)} className="rounded-full bg-emerald-800 px-4 py-2.5 text-sm font-semibold text-white disabled:opacity-60">Run safe public check</button>{project.verification === "verified" && <button disabled={busy} onClick={() => void startScan(project, false)} className="rounded-full border border-emerald-800 px-4 py-2.5 text-sm font-semibold text-emerald-900 disabled:opacity-60">Run full security scan</button>}{project.verification !== "verified" && <button disabled={busy} onClick={() => void requestDnsChallenge(project)} className="rounded-full border border-slate-300 px-4 py-2.5 text-sm font-semibold">Verify ownership for active checks</button>}</div>{(scans[project.id] ?? []).length > 0 && <div className="mt-5 border-t border-slate-100 pt-4"><h3 className="text-xs font-semibold uppercase tracking-wider text-slate-500">Recent checks</h3><ul className="mt-2 grid gap-2">{(scans[project.id] ?? []).slice(0, 3).map((scan) => <li key={scan.id} className="flex flex-wrap items-center justify-between gap-2 text-sm"><a href={`/scans/${scan.id}`} className="font-medium text-emerald-800">{scan.stage.replaceAll("_", " ")}</a><span className="text-slate-500">{scan.status}</span></li>)}</ul></div>}</article>)}</div>}
  </section>;
}
