import { ScanComparison } from "./ui";

export default async function ComparisonPage({ params }: { params: Promise<{ scanId: string; otherScanId: string }> }) {
  const { scanId, otherScanId } = await params;
  return <main className="mx-auto max-w-5xl px-6 py-10"><header className="flex items-center justify-between"><a href="/" className="text-xl font-semibold">Bug Meter</a><a href="/dashboard" className="text-sm text-slate-600">Projects</a></header><ScanComparison scanId={scanId} otherScanId={otherScanId}/></main>;
}
