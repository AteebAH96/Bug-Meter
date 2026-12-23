import { ScanProgress } from "./ui";

export default async function ScanPage({ params }: { params: Promise<{ scanId: string }> }) {
  const { scanId } = await params;
  return <main className="mx-auto max-w-4xl px-6 py-10"><header className="flex items-center justify-between"><a href="/" className="text-xl font-semibold">Bug Meter</a><a href="/dashboard" className="text-sm text-slate-600">Projects</a></header><ScanProgress scanId={scanId} /></main>;
}
