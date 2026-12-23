"use client";

import { FormEvent, useEffect, useState } from "react";
import { useRouter } from "next/navigation";

const api = process.env.NEXT_PUBLIC_API_ORIGIN ?? "http://localhost:4000";
type Role = "account_a" | "account_b" | "admin";
type Credential = { id: string; role: Role; label: string; updatedAt: string };
type Recipe = { loginPagePath: string; loginSubmitPath: string; usernameSelector: string; passwordSelector: string; submitSelector: string; accountAPaths: string[]; accountBPaths: string[]; adminPaths: string[]; logoutPath: string };
const emptyRecipe: Recipe = { loginPagePath: "/login", loginSubmitPath: "/login", usernameSelector: 'input[name="email"]', passwordSelector: 'input[type="password"]', submitSelector: 'button[type="submit"]', accountAPaths: [], accountBPaths: [], adminPaths: [], logoutPath: "" };
async function csrfToken() { const response = await fetch(`${api}/api/auth/csrf`, { credentials: "include" }); const data = await response.json() as { csrfToken?: string }; if (!response.ok || !data.csrfToken) throw new Error("Secure request could not start."); return data.csrfToken; }
function paths(value: string) { return value.split(/\r?\n|,/).map((path) => path.trim()).filter(Boolean); }

export function ProjectTesting({ projectId }: { projectId: string }) {
  const router = useRouter();
  const [project, setProject] = useState<{ name: string; verification: "verified" | "unverified" } | null>(null);
  const [recipe, setRecipe] = useState<Recipe>(emptyRecipe);
  const [credentials, setCredentials] = useState<Credential[]>([]);
  const [role, setRole] = useState<Role>("account_a");
  const [label, setLabel] = useState("");
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [busy, setBusy] = useState(false);

  async function load() {
    const response = await fetch(`${api}/api/projects/${projectId}/testing`, { credentials: "include", cache: "no-store" });
    if (response.status === 401) { router.replace("/login"); return; }
    const data = await response.json() as { project?: { name: string; verification: "verified" | "unverified"; recipe?: Omit<Recipe, "logoutPath"> & { logoutPath?: string } | null }; credentials?: Credential[] };
    if (!response.ok || !data.project) throw new Error("Project testing settings could not be loaded.");
    setProject(data.project); setRecipe(data.project.recipe ? { ...emptyRecipe, ...data.project.recipe, logoutPath: data.project.recipe.logoutPath ?? "" } : emptyRecipe); setCredentials(data.credentials ?? []);
  }
  useEffect(() => { void load().catch((reason: unknown) => setError(reason instanceof Error ? reason.message : "Settings could not be loaded.")); }, [projectId]);
  function update<K extends keyof Recipe>(key: K, value: Recipe[K]) { setRecipe((current) => ({ ...current, [key]: value })); }

  async function saveRecipe(event: FormEvent) {
    event.preventDefault(); setBusy(true); setError(""); setNotice("");
    try { const token = await csrfToken(); const response = await fetch(`${api}/api/projects/${projectId}/testing/recipe`, { method: "PUT", credentials: "include", headers: { "Content-Type": "application/json", "X-CSRF-Token": token }, body: JSON.stringify({ ...recipe, accountAPaths: paths(recipe.accountAPaths.join("\n")), accountBPaths: paths(recipe.accountBPaths.join("\n")), adminPaths: paths(recipe.adminPaths.join("\n")), ...(recipe.logoutPath ? { logoutPath: recipe.logoutPath } : { logoutPath: undefined }) }) }); if (!response.ok) throw new Error(response.status === 403 ? "Verify project ownership before saving a login recipe." : "Recipe could not be saved. Check that every path starts with one slash."); setNotice("Login recipe saved."); await load(); }
    catch (reason) { setError(reason instanceof Error ? reason.message : "Recipe could not be saved."); } finally { setBusy(false); }
  }
  async function saveCredential(event: FormEvent) {
    event.preventDefault(); setBusy(true); setError(""); setNotice("");
    try { const token = await csrfToken(); const response = await fetch(`${api}/api/projects/${projectId}/testing/credentials`, { method: "POST", credentials: "include", headers: { "Content-Type": "application/json", "X-CSRF-Token": token }, body: JSON.stringify({ role, label, username, password }) }); if (!response.ok) throw new Error(response.status === 503 ? "Credential encryption is not configured on the API." : "Credential could not be saved. Check ownership and the account details."); setUsername(""); setPassword(""); setLabel(""); setNotice("Credential encrypted and saved. The username and password have been cleared from this form."); await load(); }
    catch (reason) { setError(reason instanceof Error ? reason.message : "Credential could not be saved."); } finally { setBusy(false); }
  }
  async function deleteCredential(credential: Credential) {
    if (!window.confirm(`Delete the saved ${credential.role.replaceAll("_", " ")} credential?`)) return;
    setBusy(true); setError(""); try { const token = await csrfToken(); const response = await fetch(`${api}/api/projects/${projectId}/testing/credentials/${credential.id}`, { method: "DELETE", credentials: "include", headers: { "X-CSRF-Token": token } }); if (!response.ok) throw new Error("Credential could not be deleted."); setCredentials((current) => current.filter((item) => item.id !== credential.id)); } catch (reason) { setError(reason instanceof Error ? reason.message : "Credential could not be deleted."); } finally { setBusy(false); }
  }
  async function startScan() {
    if (!window.confirm("Run the mapped logged-in checks? Bug Meter will make one login POST per saved account, then GET only the configured routes and optional logout route. It will not submit order, coupon, upload, or other write forms.")) return;
    setBusy(true); setError("");
    try { const token = await csrfToken(); const response = await fetch(`${api}/api/projects/${projectId}/scans`, { method: "POST", credentials: "include", headers: { "Content-Type": "application/json", "X-CSRF-Token": token }, body: JSON.stringify({ type: "logged_in", passiveOnly: false }) }); const data = await response.json() as { scan?: { id: string }; error?: string }; if (!response.ok || !data.scan) throw new Error(data.error === "two_test_accounts_required" ? "Save both Account A and Account B first." : data.error === "test_recipe_required" ? "Save a login recipe first." : "Logged-in scan could not start. Confirm ownership and server encryption setup."); router.push(`/scans/${data.scan.id}`); }
    catch (reason) { setError(reason instanceof Error ? reason.message : "Logged-in scan could not start."); } finally { setBusy(false); }
  }
  const accountA = credentials.some((item) => item.role === "account_a"); const accountB = credentials.some((item) => item.role === "account_b");
  const inputClass = "rounded-xl border border-slate-300 px-3 py-2.5";
  return <section className="mt-12"><p className="text-sm font-semibold uppercase tracking-widest text-emerald-800">Authorized testing</p><h1 className="mt-2 text-4xl font-semibold tracking-tight">{project?.name ?? "Login and access checks"}</h1><p className="mt-3 max-w-2xl leading-7 text-slate-600">Configure routes and two test accounts to check protected pages, account separation, and admin access.</p>
    {project?.verification !== "verified" && <p className="mt-6 rounded-xl bg-amber-50 p-4 text-sm text-amber-900">Verify ownership from the dashboard before saving credentials or running logged-in checks.</p>}
    {error && <p role="alert" className="mt-5 rounded-xl bg-red-50 p-4 text-sm text-red-800">{error}</p>}{notice && <p role="status" className="mt-5 rounded-xl bg-emerald-50 p-4 text-sm text-emerald-900">{notice}</p>}
    <form onSubmit={(event) => void saveRecipe(event)} className="mt-7 grid gap-4 rounded-3xl border border-emerald-950/10 bg-white p-5 sm:grid-cols-2"><div className="sm:col-span-2"><h2 className="text-lg font-semibold">Login recipe</h2><p className="mt-1 text-sm text-slate-600">These selectors and paths are specific to your site. Protected paths are tested with GET requests.</p></div>
      <label className="grid gap-1.5 text-sm">Login page path<input required className={inputClass} value={recipe.loginPagePath} onChange={(e) => update("loginPagePath", e.target.value)}/></label><label className="grid gap-1.5 text-sm">Login form action path<input required className={inputClass} value={recipe.loginSubmitPath} onChange={(e) => update("loginSubmitPath", e.target.value)}/></label>
      <label className="grid gap-1.5 text-sm">Username selector<input required className={inputClass} value={recipe.usernameSelector} onChange={(e) => update("usernameSelector", e.target.value)}/></label><label className="grid gap-1.5 text-sm">Password selector<input required className={inputClass} value={recipe.passwordSelector} onChange={(e) => update("passwordSelector", e.target.value)}/></label><label className="grid gap-1.5 text-sm sm:col-span-2">Submit button selector<input required className={inputClass} value={recipe.submitSelector} onChange={(e) => update("submitSelector", e.target.value)}/></label>
      <label className="grid gap-1.5 text-sm">Account A protected paths<textarea rows={3} className={inputClass} placeholder="/account" value={recipe.accountAPaths.join("\n")} onChange={(e) => update("accountAPaths", [e.target.value])}/></label><label className="grid gap-1.5 text-sm">Account B protected paths<textarea rows={3} className={inputClass} placeholder="/account" value={recipe.accountBPaths.join("\n")} onChange={(e) => update("accountBPaths", [e.target.value])}/></label><label className="grid gap-1.5 text-sm">Admin paths<textarea rows={3} className={inputClass} placeholder="/admin" value={recipe.adminPaths.join("\n")} onChange={(e) => update("adminPaths", [e.target.value])}/></label><label className="grid gap-1.5 text-sm">Optional logout path<input className={inputClass} value={recipe.logoutPath} onChange={(e) => update("logoutPath", e.target.value)}/></label>
      <button disabled={busy || project?.verification !== "verified"} className="justify-self-start rounded-full bg-emerald-800 px-5 py-3 text-sm font-semibold text-white disabled:opacity-50">Save recipe</button>
    </form>
    <form onSubmit={(event) => void saveCredential(event)} className="mt-5 grid gap-3 rounded-3xl border border-emerald-950/10 bg-white p-5 sm:grid-cols-2"><div className="sm:col-span-2"><h2 className="text-lg font-semibold">Save test credential</h2><p className="mt-1 text-sm text-slate-600">Encrypted by the API with AES-256-GCM. Secrets are never shown again or included in scan results.</p></div><label className="grid gap-1.5 text-sm">Account role<select className={inputClass} value={role} onChange={(e) => setRole(e.target.value as Role)}><option value="account_a">Account A</option><option value="account_b">Account B</option><option value="admin">Admin</option></select></label><label className="grid gap-1.5 text-sm">Label<input required maxLength={80} className={inputClass} value={label} onChange={(e) => setLabel(e.target.value)} placeholder="Staging user A"/></label><label className="grid gap-1.5 text-sm">Username<input required autoComplete="off" className={inputClass} value={username} onChange={(e) => setUsername(e.target.value)}/></label><label className="grid gap-1.5 text-sm">Password<input required type="password" autoComplete="new-password" className={inputClass} value={password} onChange={(e) => setPassword(e.target.value)}/></label><button disabled={busy || project?.verification !== "verified"} className="justify-self-start rounded-full border border-emerald-800 px-5 py-3 text-sm font-semibold text-emerald-900 disabled:opacity-50">Encrypt and save</button></form>
    <div className="mt-5 rounded-3xl border border-emerald-950/10 bg-white p-5"><h2 className="text-lg font-semibold">Saved credentials</h2>{credentials.length === 0 ? <p className="mt-2 text-sm text-slate-600">No test accounts saved.</p> : <ul className="mt-3 divide-y divide-slate-100">{credentials.map((credential) => <li key={credential.id} className="flex items-center justify-between gap-3 py-3"><span><strong>{credential.role.replaceAll("_", " ")}</strong> · {credential.label}</span><button disabled={busy} onClick={() => void deleteCredential(credential)} className="text-sm font-semibold text-red-700">Delete</button></li>)}</ul>}<button disabled={busy || project?.verification !== "verified" || !accountA || !accountB} onClick={() => void startScan()} className="mt-4 rounded-full bg-emerald-800 px-5 py-3 text-sm font-semibold text-white disabled:opacity-50">Run logged-in checks</button></div>
  </section>;
}
