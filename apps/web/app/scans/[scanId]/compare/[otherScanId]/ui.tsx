"use client";

import { useEffect, useState } from "react";

const api = process.env.NEXT_PUBLIC_API_ORIGIN ?? "http://localhost:4000";
type Finding = { id: string; checkId: string; category: string; severity: string; explanation: string; recommendedFix: string };
type Score = { overallScore: number | null; state: string } | null;
type Comparison = { compatible: boolean; warning: string | null; current: { id: string; status: string; createdAt: string; scoring: Score }; previous: { id: string; status: string; createdAt: string; scoring: Score }; added: Finding[]; fixed: Finding[]; remaining: Finding[] };

export function ScanComparison({ scanId, otherScanId }: { scanId: string; otherScanId: string }) {
  const [comparison, setComparison] = useState<Comparison | null>(null);
  const [error, setError] = useState("");
  useEffect(() => {
    let active = true;
    void fetch(`${api}/api/scans/${scanId}/compare/${otherScanId}`, { credentials: "include", cache: "no-store" }).then(async (response) => {
      if (response.status === 401) { window.location.assign("/login"); return; }
      const data = await response.json() as { comparison?: Comparison };
      if (!response.ok || !data.comparison) throw new Error("These scans could not be compared.");
      if (active) setComparison(data.comparison);
    }).catch((reason: unknown) => { if (active) setError(reason instanceof Error ? reason.message : "Comparison could not be loaded."); });
    return () => { active = false; };
  }, [scanId, otherScanId]);
  return <section className="mt-14 pb-20"><p className="text-sm font-semibold uppercase tracking-widest text-emerald-800">Scan history</p><h1 className="mt-2 text-4xl font-semibold tracking-tight">Compare scans</h1><a href={`/scans/${scanId}`} className="mt-3 inline-block text-sm font-semibold text-emerald-800">Back to current results</a>{error && <p role="alert" className="mt-5 rounded-xl bg-red-50 p-4 text-sm text-red-800">{error}</p>}{!comparison && !error ? <div className="mt-7 animate-pulse rounded-3xl bg-white p-8 text-slate-500">Comparing issue fingerprints…</div> : comparison && <><div className="mt-7 grid gap-3 sm:grid-cols-2"><ScoreCard label="Previous scan" scan={comparison.previous}/><ScoreCard label="Current scan" scan={comparison.current}/></div>{comparison.warning && <p className="mt-4 rounded-xl bg-amber-50 p-4 text-sm text-amber-900">{comparison.warning}</p>}<div className="mt-5 grid gap-4 lg:grid-cols-3"><FindingList title={`New (${comparison.added.length})`} items={comparison.added} tone="red"/><FindingList title={`Fixed (${comparison.fixed.length})`} items={comparison.fixed} tone="green"/><FindingList title={`Remaining (${comparison.remaining.length})`} items={comparison.remaining} tone="slate"/></div></>}</section>;
}
function ScoreCard({ label, scan }: { label: string; scan: Comparison["current"] }) { return <section className="rounded-2xl border border-emerald-950/10 bg-white p-5"><p className="text-xs font-semibold uppercase tracking-wider text-slate-500">{label}</p><p className="mt-2 text-3xl font-semibold">{scan.scoring?.overallScore === null || !scan.scoring ? "—" : `${scan.scoring.overallScore}/100`}</p><p className="mt-1 text-sm text-slate-600">{new Date(scan.createdAt).toLocaleString()} · {scan.status}</p></section>; }
function FindingList({ title, items, tone }: { title: string; items: Finding[]; tone: "red" | "green" | "slate" }) { const color = tone === "red" ? "border-red-200" : tone === "green" ? "border-emerald-200" : "border-slate-200"; return <section className={`rounded-2xl border ${color} bg-white p-4`}><h2 className="font-semibold">{title}</h2>{items.length ? <ul className="mt-3 grid gap-2">{items.map((item) => <li key={item.id} className="rounded-xl bg-slate-50 p-3"><p className="text-xs font-semibold uppercase text-slate-500">{item.severity} · {item.category}</p><p className="mt-1 text-sm font-medium">{item.checkId.replaceAll(".", " · ")}</p><p className="mt-1 text-xs leading-5 text-slate-600">{item.explanation}</p></li>)}</ul> : <p className="mt-3 text-sm text-slate-500">None.</p>}</section>; }
