import { Dashboard } from "./ui";

export default function DashboardPage() {
  return <main className="mx-auto max-w-5xl px-6 py-10"><header className="flex items-center justify-between"><a href="/" className="text-xl font-semibold">Bug Meter</a><nav className="flex gap-4 text-sm text-slate-600"><a href="/pricing">Plans</a><a href="/admin">Admin</a><a href="/code-scan">Code scan</a><a href="/testing">Logged-in testing</a><a href="/">Home</a></nav></header><Dashboard /></main>;
}
