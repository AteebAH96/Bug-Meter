"use client";

import { useEffect, useState } from "react";

const api = process.env.NEXT_PUBLIC_API_ORIGIN ?? "http://localhost:4000";
type Project = { id: string; name: string; url: string; verification: "verified" | "unverified" };

export function ProjectTestingList() {
  const [projects, setProjects] = useState<Project[]>([]);
  const [error, setError] = useState("");
  useEffect(() => { let active = true; void fetch(`${api}/api/projects?limit=100`, { credentials: "include", cache: "no-store" }).then(async (response) => { if (response.status === 401) { window.location.assign("/login"); return; } const data = await response.json() as { projects?: Project[] }; if (!response.ok) throw new Error("Projects could not be loaded."); if (active) setProjects(data.projects ?? []); }).catch((reason: unknown) => { if (active) setError(reason instanceof Error ? reason.message : "Projects could not be loaded."); }); return () => { active = false; }; }, []);
  return <section className="mt-14"><p className="text-sm font-semibold uppercase tracking-widest text-emerald-800">Authorized testing</p><h1 className="mt-2 text-4xl font-semibold tracking-tight">Choose a project</h1><p className="mt-3 max-w-2xl leading-7 text-slate-600">Save encrypted test accounts and a read-only login recipe for a domain you have verified.</p>{error && <p role="alert" className="mt-5 rounded-xl bg-red-50 p-4 text-sm text-red-800">{error}</p>}<ul className="mt-6 grid gap-3">{projects.map((project) => <li key={project.id} className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-emerald-950/10 bg-white p-4"><div><p className="font-semibold">{project.name}</p><p className="mt-1 break-all text-sm text-slate-500">{project.url}</p></div><a href={`/projects/${project.id}/testing`} className="rounded-full bg-emerald-800 px-4 py-2 text-sm font-semibold text-white">Configure</a></li>)}</ul>{projects.length === 0 && !error && <p className="mt-6 rounded-2xl bg-white p-6 text-sm text-slate-600">No projects yet. Add one from the dashboard.</p>}</section>;
}
