import { SharedReport } from "./ui";
import type { Metadata } from "next";

export const metadata: Metadata = { title: "Shared Bug Meter report", robots: { index: false, follow: false }, referrer: "no-referrer" };

export default async function SharedReportPage({ params }: { params: Promise<{ token: string }> }) {
  const { token } = await params;
  return <main className="mx-auto max-w-5xl px-6 py-10"><header className="flex items-center justify-between"><a href="/" className="text-xl font-semibold">Bug Meter</a><span className="text-sm text-slate-500">Private report link</span></header><SharedReport token={token}/></main>;
}
