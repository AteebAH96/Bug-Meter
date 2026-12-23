import { ProjectTestingList } from "./list-ui";

export default function TestingPage() {
  return <main className="mx-auto max-w-4xl px-6 py-10"><header className="flex items-center justify-between"><a href="/" className="text-xl font-semibold">Bug Meter</a><a href="/dashboard" className="text-sm text-slate-600">Projects</a></header><ProjectTestingList/></main>;
}
