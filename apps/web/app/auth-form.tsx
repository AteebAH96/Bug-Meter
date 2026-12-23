"use client";

import { FormEvent, useState } from "react";
import { useRouter } from "next/navigation";

const apiOrigin = process.env.NEXT_PUBLIC_API_ORIGIN ?? "http://localhost:4000";

export function AuthForm({ mode }: { mode: "login" | "signup" }) {
  const router = useRouter();
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError("");
    setBusy(true);
    const form = new FormData(event.currentTarget);
    try {
      const csrfResponse = await fetch(`${apiOrigin}/api/auth/csrf`, { credentials: "include" });
      const csrf = await csrfResponse.json() as { csrfToken?: string };
      if (!csrfResponse.ok || !csrf.csrfToken) throw new Error("Could not start a secure session. Please try again.");
      const response = await fetch(`${apiOrigin}/api/auth/${mode}`, {
        method: "POST",
        credentials: "include",
        headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf.csrfToken },
        body: JSON.stringify({ email: form.get("email"), password: form.get("password") }),
      });
      if (!response.ok) {
        setError(response.status === 409 ? "An account with this email already exists." : response.status === 401 ? "Email or password is incorrect." : "Please check your details and try again.");
        return;
      }
      router.push("/dashboard");
      router.refresh();
    } catch {
      setError("Bug Meter could not reach the account service. Please try again shortly.");
    } finally { setBusy(false); }
  }

  return <form className="mt-8 grid gap-4" onSubmit={(event) => void submit(event)}>
    <label className="grid gap-2 text-sm">Email<input name="email" type="email" required autoComplete="email" maxLength={254} className="rounded-xl border border-slate-300 bg-white px-4 py-3" /></label>
    <label className="grid gap-2 text-sm">Password<input name="password" type="password" required minLength={mode === "signup" ? 12 : undefined} maxLength={128} autoComplete={mode === "signup" ? "new-password" : "current-password"} className="rounded-xl border border-slate-300 bg-white px-4 py-3" />{mode === "signup" && <span className="text-xs text-slate-500">Use at least 12 characters.</span>}</label>
    {error && <p role="alert" className="rounded-xl bg-red-50 px-4 py-3 text-sm text-red-800">{error}</p>}
    <button disabled={busy} className="mt-2 rounded-full bg-emerald-800 px-5 py-3 font-semibold text-white disabled:opacity-60">{busy ? "Please wait…" : mode === "signup" ? "Create account" : "Log in"}</button>
  </form>;
}
