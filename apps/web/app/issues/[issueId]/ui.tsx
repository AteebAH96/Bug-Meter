"use client";

import { useEffect, useState } from "react";

const api = process.env.NEXT_PUBLIC_API_ORIGIN ?? "http://localhost:4000";
type Issue = { id: string; checkId: string; category: string; severity: string; confidence: string; pageUrl: string | null; viewport: number | null; selector: string | null; boundingBox: { x: number; y: number; width: number; height: number } | null; evidence: string | null; explanation: string; recommendedFix: string; fixPrompt: string };
type Screenshot = { id: string; kind: string | null; viewport: number | null; url: string };

export function IssueDetail({ issueId }: { issueId: string }) {
  const [issue, setIssue] = useState<Issue | null>(null);
  const [scanId, setScanId] = useState("");
  const [screenshots, setScreenshots] = useState<Screenshot[]>([]);
  const [error, setError] = useState("");
  const [copied, setCopied] = useState(false);
  useEffect(() => {
    let active = true;
    void fetch(`${api}/api/issues/${issueId}`, { credentials: "include", cache: "no-store" }).then(async (response) => {
      if (response.status === 401) { window.location.assign("/login"); return; }
      const data = await response.json() as { issue?: Issue; scan?: { id: string }; screenshots?: Screenshot[] };
      if (!response.ok || !data.issue) throw new Error("Issue could not be found.");
      if (active) { setIssue(data.issue); setScanId(data.scan?.id ?? ""); setScreenshots(data.screenshots ?? []); }
    }).catch((reason: unknown) => { if (active) setError(reason instanceof Error ? reason.message : "Issue could not be loaded."); });
    return () => { active = false; };
  }, [issueId]);
  async function copyPrompt() {
    if (!issue) return;
    try { await navigator.clipboard.writeText(issue.fixPrompt); setCopied(true); window.setTimeout(() => setCopied(false), 1800); }
    catch { setError("Clipboard access was unavailable. Select and copy the prompt below."); }
  }
  return <section className="mt-14 pb-20"><p className="text-sm font-semibold uppercase tracking-widest text-emerald-800">Issue detail</p><h1 className="mt-2 text-4xl font-semibold tracking-tight">Finding</h1>{error && <p role="alert" className="mt-5 rounded-xl bg-red-50 p-4 text-sm text-red-800">{error}</p>}{!issue && !error ? <div className="mt-7 animate-pulse rounded-3xl bg-white p-8 text-slate-500">Loading issue…</div> : issue && <><div className="mt-7 rounded-3xl border border-emerald-950/10 bg-white p-6 sm:p-8"><div className="flex flex-wrap justify-between gap-3"><div><p className="text-xs font-semibold uppercase tracking-wider text-slate-500">{issue.category.replaceAll("_", " / ")} · {issue.confidence} confidence</p><h2 className="mt-2 text-2xl font-semibold">{issue.checkId.replaceAll(".", " · ").replaceAll("_", " ")}</h2></div><span className="h-fit rounded-full bg-amber-50 px-3 py-1 text-xs font-semibold uppercase text-amber-900">{issue.severity}</span></div><p className="mt-5 text-lg leading-8 text-slate-700">{issue.explanation}</p>{issue.pageUrl && <a href={issue.pageUrl} target="_blank" rel="noreferrer" className="mt-4 block break-all text-sm text-emerald-800 underline">{issue.pageUrl}</a>}<div className="mt-6 grid gap-4 sm:grid-cols-2"><section className="rounded-2xl bg-slate-50 p-4"><h3 className="font-semibold">Recommended fix</h3><p className="mt-2 text-sm leading-6 text-slate-700">{issue.recommendedFix}</p></section><section className="rounded-2xl bg-emerald-50 p-4"><div className="flex items-center justify-between gap-3"><h3 className="font-semibold">Copyable developer prompt</h3><button onClick={() => void copyPrompt()} className="rounded-full border border-emerald-900/20 px-3 py-1.5 text-xs font-semibold">{copied ? "Copied" : "Copy"}</button></div><p className="mt-2 text-sm leading-6 text-slate-700">{issue.fixPrompt}</p></section></div><details className="mt-5 rounded-2xl border border-slate-200 p-4"><summary className="cursor-pointer text-sm font-semibold">Technical evidence</summary><dl className="mt-4 grid gap-3 text-sm"><div><dt className="font-semibold text-slate-700">Observed evidence</dt><dd className="mt-1 break-words text-slate-600">{issue.evidence ?? "No text evidence was recorded."}</dd></div><div><dt className="font-semibold text-slate-700">Selector</dt><dd className="mt-1 break-all font-mono text-slate-600">{issue.selector ?? "Not available"}</dd></div><div><dt className="font-semibold text-slate-700">Viewport</dt><dd className="mt-1 text-slate-600">{issue.viewport ? `${issue.viewport}px` : "Not applicable"}</dd></div>{issue.boundingBox && <div><dt className="font-semibold text-slate-700">Element position</dt><dd className="mt-1 text-slate-600">x {Math.round(issue.boundingBox.x)}, y {Math.round(issue.boundingBox.y)}, {Math.round(issue.boundingBox.width)} × {Math.round(issue.boundingBox.height)} px</dd></div>}</dl></details></div>{screenshots.length > 0 && <section className="mt-7"><h2 className="text-2xl font-semibold">Related screenshots</h2><ul className="mt-4 grid gap-4 sm:grid-cols-2">{screenshots.map((image) => <li key={image.id} className="overflow-hidden rounded-2xl border border-emerald-950/10 bg-white"><PrivateImage url={`${api}${image.url}`} alt={`Evidence screenshot at ${image.viewport ?? "unknown"} pixels`}/><p className="p-3 text-xs text-slate-500">{image.viewport}px · {image.kind?.replaceAll("_", " ")}</p></li>)}</ul></section>}<a href={`/scans/${scanId}`} className="mt-6 inline-block text-sm font-semibold text-emerald-800">Back to scan</a></>}</section>;
}

function PrivateImage({ url, alt }: { url: string; alt: string }) {
  const [src, setSrc] = useState("");
  useEffect(() => { let live = true; let objectUrl = ""; void fetch(url, { credentials: "include" }).then((response) => { if (!response.ok) throw new Error(); return response.blob(); }).then((blob) => { if (live) { objectUrl = URL.createObjectURL(blob); setSrc(objectUrl); } }).catch(() => undefined); return () => { live = false; if (objectUrl) URL.revokeObjectURL(objectUrl); }; }, [url]);
  return src ? <img src={src} alt={alt} className="w-full"/> : <div className="flex aspect-video items-center justify-center bg-slate-100 text-xs text-slate-500">Loading private screenshot…</div>;
}
