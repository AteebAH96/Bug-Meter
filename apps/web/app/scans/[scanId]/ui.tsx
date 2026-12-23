"use client";

import { useEffect, useMemo, useState } from "react";
import { useRouter } from "next/navigation";

type Check = { checkId: string; status: "pass" | "fail" | "warn" | "not_verified" | "not_applicable"; evidence?: string; reason?: string; details?: string[]; viewport?: number };
type Issue = { id: string; checkId: string; category: string; severity: string; confidence: string; pageUrl: string | null; viewport: number | null; selector: string | null; evidence: string | null; explanation: string; recommendedFix: string; fixPrompt: string };
type ScoreCategory = { category: string; score: number | null; coverage: number; state: string; passed: number; failed: number; warned: number; notVerified: number; notApplicable: number };
type Score = { version: string; overallScore: number | null; state: string; categories: ScoreCategory[]; counts: Record<string, number> };
type Screenshot = { id: string; pageUrl: string | null; viewport: number | null; kind: string | null; url: string };
type Share = { id: string; expiresAt: string | null; revokedAt: string | null; createdAt: string; active: boolean };
type Scan = { id: string; projectId: string; status: string; stage: string; type: string; failureCode: string | null; checkResults: Check[]; scoring?: Score | null; issues: Issue[]; screenshots: Screenshot[] };
const api = process.env.NEXT_PUBLIC_API_ORIGIN ?? "http://localhost:4000";

async function csrfToken(): Promise<string> {
  const response = await fetch(`${api}/api/auth/csrf`, { credentials: "include" });
  const data = await response.json() as { csrfToken?: string };
  if (!response.ok || !data.csrfToken) throw new Error("Secure request could not start.");
  return data.csrfToken;
}

export function ScanProgress({ scanId }: { scanId: string }) {
  const router = useRouter();
  const [scan, setScan] = useState<Scan | null>(null);
  const [shares, setShares] = useState<Share[]>([]);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [search, setSearch] = useState("");
  const [category, setCategory] = useState("all");
  const [severity, setSeverity] = useState("all");
  const [shareUrl, setShareUrl] = useState("");
  const [history, setHistory] = useState<Array<{ id: string; createdAt: string; status: string; type: string }>>([]);

  async function refresh(): Promise<Scan | null> {
    const response = await fetch(`${api}/api/scans/${scanId}`, { credentials: "include", cache: "no-store" });
    if (response.status === 401) { router.replace("/login"); return null; }
    const data = await response.json() as { scan?: Scan };
    if (!response.ok || !data.scan) throw new Error("Scan could not be found.");
    setScan(data.scan);
    return data.scan;
  }

  async function refreshShares() {
    const response = await fetch(`${api}/api/scans/${scanId}/reports`, { credentials: "include", cache: "no-store" });
    if (response.ok) setShares((await response.json() as { reports: Share[] }).reports);
  }

  useEffect(() => {
    let active = true;
    let source: EventSource | null = null;
    async function load() {
      try {
        const value = await refresh();
        if (!active || !value) return;
        await refreshShares();
        if (["completed", "partial", "failed", "cancelled"].includes(value.status)) return;
        source = new EventSource(`${api}/api/scans/${scanId}/events`, { withCredentials: true });
        source.onmessage = (event) => {
          if (!active) return;
          try {
            const value = JSON.parse(event.data) as Partial<Scan>;
            setScan((current) => current ? { ...current, ...value, issues: current.issues, screenshots: current.screenshots } : null);
            if (value.status && ["completed", "partial", "failed", "cancelled"].includes(value.status)) {
              source?.close();
              void refresh().catch(() => undefined);
            }
          } catch { setError("Scan progress could not be read."); }
        };
        source.onerror = () => { source?.close(); if (active) { const timer = window.setInterval(() => { void refresh().catch(() => undefined); }, 2500); window.setTimeout(() => window.clearInterval(timer), 60_000); } };
      } catch (reason) { if (active) setError(reason instanceof Error ? reason.message : "Scan could not be loaded."); }
    }
    void load();
    return () => { active = false; source?.close(); };
  }, [scanId]);

  useEffect(() => {
    if (!scan?.projectId || !["completed", "partial"].includes(scan.status)) return;
    void fetch(`${api}/api/projects/${scan.projectId}/scans`, { credentials: "include", cache: "no-store" }).then(async (response) => {
      if (response.ok) setHistory((await response.json() as { scans: Array<{ id: string; createdAt: string; status: string; type: string }> }).scans.filter((item) => item.id !== scan.id && ["completed", "partial"].includes(item.status)));
    }).catch(() => undefined);
  }, [scan?.projectId, scan?.status, scan?.id]);

  async function cancel() {
    setBusy(true); setError("");
    try {
      const token = await csrfToken();
      const response = await fetch(`${api}/api/scans/${scanId}/cancel`, { method: "POST", credentials: "include", headers: { "Content-Type": "application/json", "X-CSRF-Token": token }, body: "{}" });
      if (!response.ok) throw new Error("This scan can no longer be cancelled.");
      setScan((current) => current ? { ...current, stage: "cancelling" } : current);
    } catch (reason) { setError(reason instanceof Error ? reason.message : "Scan could not be cancelled."); }
    finally { setBusy(false); }
  }

  async function rerun() {
    if (!scan || !window.confirm("Start a new passive public scan for this project?")) return;
    setBusy(true); setError("");
    try {
      const token = await csrfToken();
      const response = await fetch(`${api}/api/projects/${scan.projectId}/scans`, { method: "POST", credentials: "include", headers: { "Content-Type": "application/json", "X-CSRF-Token": token }, body: JSON.stringify({ type: "quick_public", passiveOnly: true }) });
      const data = await response.json() as { scan?: { id: string } };
      if (!response.ok || !data.scan) throw new Error("A new scan could not be started.");
      router.push(`/scans/${data.scan.id}`);
    } catch (reason) { setError(reason instanceof Error ? reason.message : "A new scan could not be started."); }
    finally { setBusy(false); }
  }

  async function downloadPdf() {
    setBusy(true); setError("");
    try {
      const response = await fetch(`${api}/api/scans/${scanId}/report.pdf`, { credentials: "include" });
      if (!response.ok) throw new Error("PDF report could not be downloaded.");
      const blob = await response.blob(); const url = URL.createObjectURL(blob); const anchor = document.createElement("a");
      anchor.href = url; anchor.download = `bug-meter-${scanId}.pdf`; anchor.click(); URL.revokeObjectURL(url);
    } catch (reason) { setError(reason instanceof Error ? reason.message : "PDF report could not be downloaded."); }
    finally { setBusy(false); }
  }

  async function createShare() {
    setBusy(true); setError("");
    try {
      const token = await csrfToken();
      const response = await fetch(`${api}/api/scans/${scanId}/reports/share`, { method: "POST", credentials: "include", headers: { "Content-Type": "application/json", "X-CSRF-Token": token }, body: JSON.stringify({ expiresInDays: 7 }) });
      const data = await response.json() as { report?: { id: string; url: string } };
      if (!response.ok || !data.report) throw new Error(data.report ? "Share link could not be created." : "Share link could not be created. You can have up to five active links for this scan.");
      setShareUrl(data.report.url); await refreshShares();
    } catch (reason) { setError(reason instanceof Error ? reason.message : "Share link could not be created."); }
    finally { setBusy(false); }
  }

  async function revokeShare(id: string) {
    setBusy(true); setError("");
    try {
      const token = await csrfToken();
      const response = await fetch(`${api}/api/reports/${id}/share`, { method: "DELETE", credentials: "include", headers: { "Content-Type": "application/json", "X-CSRF-Token": token }, body: "{}" });
      if (!response.ok) throw new Error("Share link could not be revoked.");
      setShareUrl(""); await refreshShares();
    } catch (reason) { setError(reason instanceof Error ? reason.message : "Share link could not be revoked."); }
    finally { setBusy(false); }
  }

  const filteredIssues = useMemo(() => (scan?.issues ?? []).filter((issue) => (category === "all" || issue.category === category) && (severity === "all" || issue.severity === severity) && `${issue.checkId} ${issue.explanation} ${issue.recommendedFix} ${issue.pageUrl ?? ""}`.toLowerCase().includes(search.toLowerCase())), [scan?.issues, category, severity, search]);
  const topFixes = useMemo(() => [...(scan?.issues ?? [])].sort((a, b) => severityRank(a.severity) - severityRank(b.severity)).slice(0, 3), [scan?.issues]);

  return <section className="mx-auto mt-12 max-w-6xl pb-20">
    <div className="flex flex-wrap items-end justify-between gap-4"><div><p className="text-sm font-semibold uppercase tracking-widest text-emerald-800">Bug Meter report</p><h1 className="mt-2 text-4xl font-semibold tracking-tight">{scan && ["completed", "partial"].includes(scan.status) ? "Scan results" : "Scan progress"}</h1></div>{scan && ["queued", "running"].includes(scan.status) && <button disabled={busy} onClick={() => void cancel()} className="rounded-full border border-slate-300 bg-white px-4 py-2.5 text-sm font-semibold">Cancel scan</button>}</div>
    {error && <p role="alert" className="mt-5 rounded-xl bg-red-50 px-4 py-3 text-sm text-red-800">{error}</p>}
    {!scan ? <div className="mt-8 animate-pulse rounded-3xl bg-white p-8 text-slate-500">Loading scan…</div> : <>
      {!(["completed", "partial", "failed", "cancelled"].includes(scan.status)) && <div className="mt-8 rounded-3xl border border-emerald-950/10 bg-white p-6"><p className="text-sm text-slate-500">Current stage</p><p className="mt-1 text-xl font-semibold capitalize">{scan.stage.replaceAll("_", " ")}</p><div className="mt-5 h-2 overflow-hidden rounded-full bg-slate-100"><div className={`h-full rounded-full bg-emerald-700 transition-all ${scan.status === "running" ? "w-2/3" : "w-1/4"}`} /></div><p className="mt-3 text-sm text-slate-500">Status: {scan.status}</p></div>}
      {scan.failureCode && <p className="mt-5 rounded-xl bg-amber-50 px-4 py-3 text-sm text-amber-900">The scan stopped with reason: {scan.failureCode.replaceAll("_", " ")}.</p>}
      {scan.scoring && <section className="mt-7 rounded-3xl border border-emerald-950/10 bg-white p-6 sm:p-8"><div className="flex flex-wrap items-end justify-between gap-4"><div><p className="text-xs font-semibold uppercase tracking-wider text-slate-500">Overall score · {scan.scoring.version}</p><p className="mt-2 text-5xl font-semibold tracking-tight">{scan.scoring.overallScore === null ? "—" : scan.scoring.overallScore}<span className="text-xl text-slate-400">{scan.scoring.overallScore === null ? "" : "/100"}</span></p><p className="mt-2 text-sm font-medium text-emerald-800">{scan.scoring.overallScore === null ? "Insufficient data" : scan.scoring.overallScore >= 80 ? "Good" : scan.scoring.overallScore >= 60 ? "Needs work" : "Poor"} · {scan.scoring.state}</p></div><div className="flex flex-wrap gap-2"><button disabled={busy} onClick={() => void rerun()} className="rounded-full border border-slate-300 px-4 py-2.5 text-sm font-semibold">Re-run public check</button><button disabled={busy} onClick={() => void downloadPdf()} className="rounded-full bg-emerald-800 px-4 py-2.5 text-sm font-semibold text-white">Download PDF</button><button disabled={busy} onClick={() => void createShare()} className="rounded-full border border-slate-300 px-4 py-2.5 text-sm font-semibold">Create new 7-day share link</button></div></div><p className="mt-4 text-sm text-slate-600">Pass {scan.scoring.counts.pass} · Fail {scan.scoring.counts.fail} · Warn {scan.scoring.counts.warn} · Not verified {scan.scoring.counts.not_verified}. Not verified checks are excluded from score and coverage is based on configured check weight.</p><ul className="mt-5 grid gap-3 sm:grid-cols-2 lg:grid-cols-3">{scan.scoring.categories.map((item) => <li key={item.category} className="rounded-2xl bg-slate-50 p-4"><div className="flex justify-between gap-2"><span className="font-semibold capitalize">{item.category.replaceAll("_", " / ")}</span><span>{item.score === null ? "—" : `${item.score}/100`}</span></div><p className="mt-2 text-xs capitalize text-slate-500">{item.state.replaceAll("_", " ")} · {item.coverage}% coverage</p><p className="mt-1 text-xs text-slate-500">{item.failed} fail · {item.warned} warn · {item.notVerified} not verified</p></li>)}</ul></section>}
      {topFixes.length > 0 && <section className="mt-7 rounded-3xl border border-emerald-950/10 bg-white p-5"><h2 className="text-xl font-semibold">Top fixes to start with</h2><ol className="mt-3 grid gap-2">{topFixes.map((issue) => <li key={issue.id}><a href={`/issues/${issue.id}`} className="flex gap-3 rounded-xl bg-slate-50 p-3"><span className="font-semibold text-emerald-800">{issue.severity.toUpperCase()}</span><span className="text-sm leading-6">{issue.recommendedFix}</span></a></li>)}</ol></section>}
      {(shareUrl || shares.length > 0) && <section className="mt-4 rounded-2xl border border-emerald-950/10 bg-white p-4"><h2 className="font-semibold">Private share links</h2>{shareUrl && <p className="mt-2 break-all rounded-xl bg-emerald-50 p-3 text-sm text-slate-700">{shareUrl}</p>}{shares.map((item) => <div key={item.id} className="mt-2 flex flex-wrap items-center justify-between gap-3 rounded-xl bg-slate-50 p-3"><p className="text-sm text-slate-600">{item.active ? `Active until ${new Date(item.expiresAt ?? "").toLocaleString()}` : item.revokedAt ? "Revoked" : `Expired ${item.expiresAt ? new Date(item.expiresAt).toLocaleString() : ""}`}</p>{item.active && <button disabled={busy} onClick={() => void revokeShare(item.id)} className="rounded-full border border-red-300 px-3 py-2 text-xs font-semibold text-red-800">Revoke</button>}</div>)}<p className="mt-2 text-xs text-slate-500">Shared reports hide evidence, selectors and screenshots. Each link can be revoked any time.</p></section>}
      {scan.issues.length > 0 && <section className="mt-8"><div className="flex flex-wrap items-end justify-between gap-4"><div><h2 className="text-2xl font-semibold">Issues</h2><p className="mt-1 text-sm text-slate-600">{scan.issues.length} findings · select one for evidence and fix details</p></div><div className="flex flex-wrap gap-2"><input aria-label="Search issues" value={search} onChange={(event) => setSearch(event.target.value)} placeholder="Search issues" className="rounded-xl border border-slate-300 bg-white px-3 py-2 text-sm"/><select aria-label="Filter by category" value={category} onChange={(event) => setCategory(event.target.value)} className="rounded-xl border border-slate-300 bg-white px-3 py-2 text-sm"><option value="all">All categories</option>{[...new Set(scan.issues.map((item) => item.category))].map((item) => <option key={item}>{item}</option>)}</select><select aria-label="Filter by severity" value={severity} onChange={(event) => setSeverity(event.target.value)} className="rounded-xl border border-slate-300 bg-white px-3 py-2 text-sm"><option value="all">All severities</option>{["critical", "high", "medium", "low"].map((item) => <option key={item}>{item}</option>)}</select></div></div><ul className="mt-4 grid gap-3">{filteredIssues.map((issue) => <li key={issue.id}><a href={`/issues/${issue.id}`} className="block rounded-2xl border border-emerald-950/10 bg-white p-4 transition hover:border-emerald-800"><div className="flex flex-wrap justify-between gap-2"><span className="font-semibold">{issue.checkId.replaceAll(".", " · ").replaceAll("_", " ")}</span><span className="text-xs font-semibold uppercase text-slate-600">{issue.severity} · {issue.category.replaceAll("_", " / ")}</span></div><p className="mt-2 text-sm leading-6 text-slate-600">{issue.explanation}</p><p className="mt-2 text-xs text-slate-500">{issue.pageUrl ?? "Page not recorded"}{issue.viewport ? ` · ${issue.viewport}px` : ""}</p></a></li>)}</ul>{filteredIssues.length === 0 && <p className="mt-4 rounded-2xl bg-white p-5 text-sm text-slate-500">No issues match these filters.</p>}</section>}
      {scan.issues.length === 0 && ["completed", "partial"].includes(scan.status) && <p className="mt-7 rounded-2xl bg-emerald-50 p-5 text-emerald-900">No issues were recorded by the checks that ran. Some checks may still be not verified.</p>}
      {scan.screenshots.length > 0 && <section className="mt-8"><h2 className="text-2xl font-semibold">Captured pages</h2><p className="mt-1 text-sm text-slate-600">Private screenshots at desktop, tablet and mobile widths.</p><div className="mt-4 grid gap-4 sm:grid-cols-2 lg:grid-cols-3">{scan.screenshots.slice(0, 12).map((shot) => <figure key={shot.id} className="overflow-hidden rounded-2xl border border-emerald-950/10 bg-white"><EvidenceThumbnail url={`${api}${shot.url}`} alt={`Screenshot of ${shot.pageUrl ?? "scanned page"} at ${shot.viewport ?? "unknown"} pixels`} /><figcaption className="p-3 text-xs text-slate-600">{shot.viewport}px · {shot.kind?.replaceAll("_", " ")} · {shot.pageUrl}</figcaption></figure>)}</div></section>}
      {history.length > 0 && <section className="mt-8 rounded-3xl border border-emerald-950/10 bg-white p-5"><h2 className="text-xl font-semibold">Compare with a previous scan</h2><p className="mt-1 text-sm text-slate-600">Issue fingerprints show new, fixed and remaining findings. Score comparisons are flagged when scan modes or scoring versions differ.</p><div className="mt-4 flex flex-wrap gap-2"><select id="comparison-scan" className="min-w-64 rounded-xl border border-slate-300 px-3 py-2 text-sm">{history.map((item) => <option key={item.id} value={item.id}>{new Date(item.createdAt).toLocaleString()} · {item.type.replaceAll("_", " ")}</option>)}</select><button onClick={() => { const selected = document.getElementById("comparison-scan") as HTMLSelectElement | null; if (selected?.value) router.push(`/scans/${scanId}/compare/${selected.value}`); }} className="rounded-full bg-emerald-800 px-4 py-2 text-sm font-semibold text-white">Compare scans</button></div></section>}
      {scan.checkResults.length > 0 && <details className="mt-8 rounded-2xl border border-emerald-950/10 bg-white p-5"><summary className="cursor-pointer font-semibold">Check details ({scan.checkResults.length})</summary><ul className="mt-4 grid gap-2">{scan.checkResults.map((check, index) => <li key={`${check.checkId}-${index}`} className="rounded-xl bg-slate-50 p-3"><div className="flex flex-wrap justify-between gap-2"><span className="text-sm font-medium">{check.checkId.replaceAll(".", " · ").replaceAll("_", " ")}</span><span className="text-xs capitalize text-slate-600">{check.status.replaceAll("_", " ")}</span></div>{(check.evidence || check.reason) && <p className="mt-1 text-xs leading-5 text-slate-600">{check.evidence ?? check.reason}</p>}</li>)}</ul></details>}
    </>}
  </section>;
}

function EvidenceThumbnail({ url, alt }: { url: string; alt: string }) {
  const [image, setImage] = useState("");
  useEffect(() => {
    let current = true; let objectUrl = "";
    void fetch(url, { credentials: "include" }).then((response) => { if (!response.ok) throw new Error("Image unavailable"); return response.blob(); }).then((blob) => { if (current) { objectUrl = URL.createObjectURL(blob); setImage(objectUrl); } }).catch(() => undefined);
    return () => { current = false; if (objectUrl) URL.revokeObjectURL(objectUrl); };
  }, [url]);
  return image ? <img src={image} alt={alt} className="aspect-video w-full object-cover"/> : <div className="flex aspect-video items-center justify-center bg-slate-100 text-xs text-slate-500">Loading private screenshot…</div>;
}

function severityRank(value: string): number { return ({ critical: 0, high: 1, medium: 2, low: 3 } as Record<string, number>)[value] ?? 4; }
