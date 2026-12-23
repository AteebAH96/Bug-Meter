"use client";

import { useEffect, useState } from "react";
import { useRouter } from "next/navigation";

const api = process.env.NEXT_PUBLIC_API_ORIGIN ?? "http://localhost:4000";
type Project = { id: string; name: string; url: string };
async function csrfToken() { const response = await fetch(`${api}/api/auth/csrf`, { credentials: "include" }); const data = await response.json() as { csrfToken?: string }; if (!response.ok || !data.csrfToken) throw new Error("Secure request could not start."); return data.csrfToken; }

export function CodeScanForm() {
  const router = useRouter();
  const [projects, setProjects] = useState<Project[]>([]);
  const [projectId, setProjectId] = useState("");
  const [repository, setRepository] = useState("");
  const [ref, setRef] = useState("HEAD");
  const [file, setFile] = useState<File | null>(null);
  const [authorized, setAuthorized] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  useEffect(() => { let active = true; void fetch(`${api}/api/projects?limit=100`, { credentials: "include", cache: "no-store" }).then(async (response) => { if (response.status === 401) { router.replace("/login"); return; } const data = await response.json() as { projects?: Project[] }; if (!response.ok) throw new Error("Could not load your projects."); if (active) { setProjects(data.projects ?? []); setProjectId(data.projects?.[0]?.id ?? ""); } }).catch((reason: unknown) => { if (active) setError(reason instanceof Error ? reason.message : "Could not load your projects."); }); return () => { active = false; }; }, [router]);
  async function start() {
    if (!projectId || !authorized) return;
    setBusy(true); setError("");
    try {
      const token = await csrfToken();
      const headers: Record<string, string> = { "X-CSRF-Token": token };
      let body: BodyInit;
      if (file) { if (!file.name.toLowerCase().endsWith(".zip")) throw new Error("Choose a .zip archive."); headers["Content-Type"] = "application/zip"; headers["X-Code-Scan-Authorization"] = "authorized"; body = await file.arrayBuffer(); }
      else { headers["Content-Type"] = "application/json"; body = JSON.stringify({ authorized: true, repository, ref }); }
      const response = await fetch(`${api}/api/projects/${projectId}/code-scans`, { method: "POST", credentials: "include", headers, body });
      const data = await response.json() as { scan?: { id: string }; error?: string };
      if (!response.ok || !data.scan) throw new Error(data.error === "source_storage_unavailable" ? "Private source storage is not configured on the API." : data.error === "upload_too_large" ? "The ZIP exceeds the 8 MB upload limit." : data.error === "invalid_zip_archive" ? "This file is not a valid ZIP archive." : "Code scan could not be queued. Check the repository name or ZIP file.");
      router.push(`/scans/${data.scan.id}`);
    } catch (reason) { setError(reason instanceof Error ? reason.message : "Code scan could not be queued."); } finally { setBusy(false); }
  }
  return <section className="mt-12"><p className="text-sm font-semibold uppercase tracking-widest text-emerald-800">Code scan</p><h1 className="mt-2 text-4xl font-semibold tracking-tight">Review source for risky patterns</h1><p className="mt-3 max-w-2xl leading-7 text-slate-600">Upload a ZIP or scan a public GitHub repository. Bug Meter inspects source files as data; it never runs uploaded code. Private repositories can be uploaded as ZIP files.</p>
    {error && <p role="alert" className="mt-5 rounded-xl bg-red-50 p-4 text-sm text-red-800">{error}</p>}
    <div className="mt-7 grid gap-5 rounded-3xl border border-emerald-950/10 bg-white p-5"><label className="grid gap-2 text-sm font-medium">Attach results to project<select className="rounded-xl border border-slate-300 px-3 py-2.5" value={projectId} onChange={(event) => setProjectId(event.target.value)}><option value="">Choose a project</option>{projects.map((project) => <option key={project.id} value={project.id}>{project.name} · {project.url}</option>)}</select></label>
      <div className="grid gap-3 border-t border-slate-100 pt-4"><h2 className="font-semibold">Upload a ZIP archive</h2><label className="grid gap-2 text-sm">Source archive<input type="file" accept=".zip,application/zip" onChange={(event) => { setFile(event.target.files?.[0] ?? null); if (event.target.files?.[0]) setRepository(""); }} className="rounded-xl border border-slate-300 px-3 py-2.5"/><span className="text-xs text-slate-500">Maximum compressed upload size: 8 MB. Source is deleted after the scan.</span></label></div>
      <div className="grid gap-3 border-t border-slate-100 pt-4"><h2 className="font-semibold">Or scan a public GitHub repository</h2><label className="grid gap-2 text-sm">Repository<input value={repository} onChange={(event) => { setRepository(event.target.value); if (event.target.value) setFile(null); }} placeholder="owner/repository" className="rounded-xl border border-slate-300 px-3 py-2.5"/></label><label className="grid gap-2 text-sm">Branch, tag or commit<input value={ref} onChange={(event) => setRef(event.target.value)} maxLength={200} className="rounded-xl border border-slate-300 px-3 py-2.5"/></label></div>
      <label className="flex items-start gap-3 border-t border-slate-100 pt-4 text-sm leading-6"><input type="checkbox" checked={authorized} onChange={(event) => setAuthorized(event.target.checked)} className="mt-1"/><span>I own this repository or have permission to scan it. I understand uploaded source is handled privately and deleted after analysis.</span></label>
      <button disabled={busy || !projectId || !authorized || (!file && !repository.trim())} onClick={() => void start()} className="justify-self-start rounded-full bg-emerald-800 px-5 py-3 text-sm font-semibold text-white disabled:opacity-50">{busy ? "Queueing scan…" : "Start code scan"}</button>
    </div>
    <div className="mt-5 rounded-2xl bg-emerald-50 p-4 text-sm leading-6 text-emerald-950"><strong>What it checks:</strong> committed environment/key files, masked hard-coded secret patterns, selected JavaScript/TypeScript AST patterns for dynamic execution, client-controlled price/role values, route guard review, SQL concatenation and permissive CORS. Unrecognized frameworks and unsupported checks stay marked not verified.</div>
  </section>;
}
