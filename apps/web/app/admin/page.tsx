import { AdminDashboard } from "./ui";

export default function AdminPage() {
  return <main className="mx-auto max-w-6xl px-6 py-10"><header className="flex items-center justify-between"><a href="/" className="text-xl font-semibold">Bug Meter</a><a href="/dashboard" className="text-sm text-slate-600">Dashboard</a></header><AdminDashboard/></main>;
}
