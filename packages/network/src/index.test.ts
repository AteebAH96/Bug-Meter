import { createServer, request as httpRequest } from "node:http";
import { afterEach, describe, expect, it } from "vitest";
import { createPinnedEgressProxy, isPublicAddress, safeGet, UnsafeDestinationError, validatePublicUrl } from "./index.js";

const servers: Array<ReturnType<typeof createServer>> = [];
afterEach(async () => { await Promise.all(servers.splice(0).map((server) => new Promise<void>((resolve) => server.close(() => resolve())))); });

describe("scan destination policy", () => {
  it("rejects non-web schemes, credentials, and ports outside 80 and 443", async () => {
    await expect(validatePublicUrl("file:///etc/passwd")).rejects.toMatchObject({ reason: "scheme" });
    await expect(validatePublicUrl("https://user:pass@example.com")).rejects.toMatchObject({ reason: "credentials" });
    await expect(validatePublicUrl("https://example.com:444")).rejects.toMatchObject({ reason: "port" });
  });

  it("blocks private, loopback, link-local, reserved, and mapped addresses", () => {
    for (const ip of ["10.0.0.1", "127.0.0.1", "169.254.169.254", "172.16.0.1", "192.168.1.2", "::1", "fe80::1", "fc00::1", "::ffff:127.0.0.1", "2001:db8::1"]) {
      expect(isPublicAddress(ip), ip).toBe(false);
    }
    expect(isPublicAddress("8.8.8.8"), "8.8.8.8 should be public").toBe(true);
    expect(isPublicAddress("2606:4700:4700::1111"), "2606:4700:4700::1111 should be public").toBe(true);
  });

  it("rejects a hostname if any DNS answer is non-public", async () => {
    await expect(validatePublicUrl("https://scan.example", { resolveAll: async () => [
      { address: "93.184.216.34", family: 4 }, { address: "127.0.0.1", family: 4 },
    ] })).rejects.toMatchObject({ reason: "address" });
  });

  it("pins the request to a validated address and bounds the response body", async () => {
    const server = createServer((_req, res) => { res.writeHead(200, { "content-type": "text/html" }); res.end("<title>safe fixture</title>"); });
    servers.push(server);
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const address = server.address();
    if (!address || typeof address === "string") throw new Error("fixture did not bind a TCP port");
    const response = await safeGet(`http://127.0.0.1:${address.port}/`, { allowLocalTargets: true, maxBytes: 100 });
    expect(response.status).toBe(200);
    expect(response.body.toString()).toContain("safe fixture");
    await expect(safeGet(`http://127.0.0.1:${address.port}/`, { allowLocalTargets: true, maxBytes: 4 })).rejects.toBeInstanceOf(UnsafeDestinationError);
  });

  it("supports Node lookup callbacks that request all pinned addresses", async () => {
    const server = createServer((_req, res) => { res.writeHead(200, { "content-type": "text/plain" }); res.end("pinned hostname fixture"); });
    servers.push(server);
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const address = server.address();
    if (!address || typeof address === "string") throw new Error("fixture did not bind a TCP port");
    const response = await safeGet(`http://scan-localhost:${address.port}/`, { allowLocalTargets: true, resolveAll: async () => [{ address: "127.0.0.1", family: 4 }], maxBytes: 100 });
    expect(response.status).toBe(200);
    expect(response.body.toString()).toBe("pinned hostname fixture");
  });

  it("provides an HTTP proxy that only forwards safe GET requests", async () => {
    let postRequests = 0;
    const server = createServer((request, response) => {
      if (request.method !== "GET") postRequests += 1;
      response.writeHead(200, { "content-type": "text/plain", "set-cookie": "private=secret" });
      response.end("proxied fixture");
    });
    servers.push(server);
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const address = server.address();
    if (!address || typeof address === "string") throw new Error("fixture did not bind a TCP port");
    const proxy = await createPinnedEgressProxy({ allowLocalTargets: true, maxConnections: 5, maxBytes: 100_000, maxResponseBytes: 50_000, timeoutMs: 2_000 });
    try {
      const result = await new Promise<{ status: number; body: string; setCookie?: string }>((resolve, reject) => {
        const request = httpRequest(proxy.url, { method: "GET", path: `http://127.0.0.1:${address.port}/` }, (response) => {
          const chunks: Buffer[] = [];
          response.on("data", (chunk: Buffer) => chunks.push(chunk));
          response.on("end", () => resolve({ status: response.statusCode ?? 0, body: Buffer.concat(chunks).toString(), ...(response.headers["set-cookie"] ? { setCookie: String(response.headers["set-cookie"]) } : {}) }));
        });
        request.on("error", reject);
        request.end();
      });
      expect(result).toEqual({ status: 200, body: "proxied fixture" });
      expect(postRequests).toBe(0);
    } finally { await proxy.close(); }
  });

  it("rejects a TLS tunnel when DNS resolves to a private address", async () => {
    const proxy = await createPinnedEgressProxy({ resolveAll: async () => [{ address: "127.0.0.1", family: 4 }], maxConnections: 3, maxBytes: 100_000, maxResponseBytes: 50_000, timeoutMs: 2_000 });
    try {
      const status = await new Promise<number>((resolve, reject) => {
        const request = httpRequest(proxy.url, { method: "CONNECT", path: "private.example:443" });
        request.once("connect", (response, socket) => { resolve(response.statusCode ?? 0); socket.destroy(); });
        request.once("error", reject);
        request.end();
      });
      expect(status).toBe(403);
    } finally { await proxy.close(); }
  });
});
