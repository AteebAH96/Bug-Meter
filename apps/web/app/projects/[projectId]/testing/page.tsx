import { ProjectTesting } from "./ui";

export default async function ProjectTestingPage({ params }: { params: Promise<{ projectId: string }> }) {
  const { projectId } = await params;
  return <main className="mx-auto max-w-4xl px-6 py-10"><header className="flex items-center justify-between"><a href="/" className="text-xl font-semibold">Bug Meter</a><a href="/testing" className="text-sm text-slate-600">All projects</a></header><ProjectTesting projectId={projectId}/></main>;
}
