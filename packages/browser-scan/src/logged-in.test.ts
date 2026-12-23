import { createServer, type Server } from "node:http";
import { afterEach, describe, expect, it } from "vitest";
import { runLoggedInChecks, type LoggedInCredential } from "./logged-in.js";

const servers: Server[] = [];
afterEach(async () => { await Promise.all(servers.splice(0).map((server) => new Promise<void>((resolve) => server.close(() => resolve())))); });

describe("authorized logged-in checks", () => {
  it("logs in once per test account and checks protected, cross-account, and admin routes without other writes", async () => {
    const server = createServer((request, response) => {
      const cookies = request.headers.cookie ?? "";
      const role = /bm_role=(account_a|account_b|admin)/.exec(cookies)?.[1];
      if (request.method === "POST" && request.url === "/auth/login") {
        const chunks: Buffer[] = [];
        request.on("data", (chunk: Buffer) => chunks.push(chunk));
        request.on("end", () => {
          const form = new URLSearchParams(Buffer.concat(chunks).toString());
          const values: Record<string, string> = { "a@example.test": "account_a", "b@example.test": "account_b", "admin@example.test": "admin" };
          const accepted = values[form.get("username") ?? ""];
          if (!accepted || form.get("password") !== "fixture-password") { response.writeHead(401); response.end("Denied"); return; }
          response.writeHead(302, { location: "/dashboard", "set-cookie": `bm_role=${accepted}; HttpOnly; SameSite=Lax; Path=/` }); response.end();
        });
        return;
      }
      if (request.url === "/logout") { response.writeHead(200, { "set-cookie": "bm_role=; Max-Age=0; HttpOnly; SameSite=Lax; Path=/" }); response.end("Logged out"); return; }
      if (request.url === "/login") { response.writeHead(200, { "content-type": "text/html" }); response.end("<form action='/auth/login' method='post'><input id='username' name='username'><input id='password' name='password' type='password'><button id='submit' type='submit'>Sign in</button></form>"); return; }
      const protectedRole = request.url === "/private/a" ? "account_a" : request.url === "/private/b" ? "account_b" : null;
      const admin = request.url === "/admin";
      if (protectedRole || admin) {
        if (!role || (protectedRole && role !== protectedRole) || (admin && role !== "admin")) { response.writeHead(403); response.end("Denied"); return; }
        response.writeHead(200, { "content-type": "text/html" }); response.end(`<main>${role} ${admin ? "admin" : "private"}</main>`); return;
      }
      response.writeHead(200, { "content-type": "text/html" }); response.end("<main>public page</main>");
    });
    servers.push(server);
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const address = server.address();
    if (!address || typeof address === "string") throw new Error("logged-in fixture failed to bind");
    const credentials: LoggedInCredential[] = [
      { role: "account_a", username: "a@example.test", password: "fixture-password" },
      { role: "account_b", username: "b@example.test", password: "fixture-password" },
      { role: "admin", username: "admin@example.test", password: "fixture-password" },
    ];
    const result = await runLoggedInChecks(`http://127.0.0.1:${address.port}/`, { loginPagePath: "/login", loginSubmitPath: "/auth/login", usernameSelector: "#username", passwordSelector: "#password", submitSelector: "#submit", accountAPaths: ["/private/a"], accountBPaths: ["/private/b"], adminPaths: ["/admin"], logoutPath: "/logout" }, credentials, { allowLocalTargets: true, timeoutMs: 8_000, maxConnections: 50, maxBytes: 2_000_000, maxResponseBytes: 128_000 });
    const status = (id: string) => result.checks.find((item) => item.checkId === id)?.status;
    expect(status("security.auth.login.account_a")).toBe("pass");
    expect(status("security.auth.login.account_b")).toBe("pass");
    expect(status("security.auth.cross_account.account_a.1")).toBe("pass");
    expect(status("security.auth.admin_denial.account_b.1")).toBe("pass");
    expect(status("security.auth.admin_access.1")).toBe("pass");
    expect(status("security.auth.logout_invalidation.account_a")).toBe("pass");
    expect(status("security.auth.write_tests")).toBe("not_verified");
    expect(result.issues).toHaveLength(0);
    expect(JSON.stringify(result)).not.toContain("fixture-password");
  }, 60_000);
});
