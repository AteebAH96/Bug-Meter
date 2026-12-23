import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { createConnection, type Socket } from "node:net";
import type { Duplex } from "node:stream";
import { safeGet, safePost, validatePublicUrl, type SafeUrlOptions } from "./index.js";

export type PinnedEgressProxy = { url: string; close: () => Promise<void> };
type ProxyOptions = SafeUrlOptions & { maxConnections: number; maxBytes: number; maxResponseBytes: number; timeoutMs: number; allowPostTo?: string; allowCookiesFromOrigin?: string; maxRequestBytes?: number };
const omittedHeaders = new Set(["connection", "content-length", "content-encoding", "transfer-encoding", "set-cookie", "set-cookie2", "proxy-authenticate", "proxy-authorization", "keep-alive", "te", "trailer", "upgrade"]);

/** A local HTTP proxy for audit browsers. HTTP requests use safeGet; TLS tunnels are pinned to an address validated here. */
export async function createPinnedEgressProxy(options: ProxyOptions): Promise<PinnedEgressProxy> {
  let remainingConnections = options.maxConnections;
  let remainingBytes = options.maxBytes;
  let closed = false;
  const sockets = new Set<Duplex>();
  const reserveConnection = () => {
    if (closed || remainingConnections < 1) return false;
    remainingConnections -= 1;
    return true;
  };
  const reserveBytes = (count: number) => {
    remainingBytes -= count;
    return remainingBytes >= 0;
  };
  const server = createServer((request, response) => { void handleHttp(request, response); });
  server.on("connect", (request, client, head) => { void handleConnect(request, client, head); });

  async function handleHttp(request: IncomingMessage, response: ServerResponse): Promise<void> {
    if (!request.url || !reserveConnection()) { respond(response, 403, "Request blocked by scan policy."); return; }
    try {
      const target = new URL(request.url);
      const cookiesAllowed = options.allowCookiesFromOrigin === target.origin;
      const headers = cookiesAllowed && typeof request.headers.cookie === "string" ? { cookie: request.headers.cookie } : undefined;
      let upstream;
      if (request.method === "POST" && options.allowPostTo === target.toString()) {
        const body = await readRequestBody(request, options.maxRequestBytes ?? 16_384);
        const rawContentType = String(request.headers["content-type"] ?? "").split(";", 1)[0]?.toLowerCase();
        if (rawContentType !== "application/x-www-form-urlencoded" && rawContentType !== "application/json") { respond(response, 415, "Request blocked by scan policy."); return; }
        upstream = await safePost(target.toString(), body, { ...(options.allowLocalTargets ? { allowLocalTargets: true } : {}), contentType: rawContentType, ...(headers ? { headers } : {}), maxBytes: Math.min(options.maxResponseBytes, remainingBytes), maxRequestBytes: options.maxRequestBytes ?? 16_384, timeoutMs: options.timeoutMs });
      } else if (request.method === "GET") {
        upstream = await safeGet(target.toString(), { ...(options.allowLocalTargets ? { allowLocalTargets: true } : {}), ...(headers ? { headers } : {}), maxBytes: Math.min(options.maxResponseBytes, remainingBytes), maxRedirects: 3, timeoutMs: options.timeoutMs });
      } else { respond(response, 403, "Request blocked by scan policy."); return; }
      if (!reserveBytes(upstream.body.length)) { respond(response, 413, "Scan byte limit reached."); return; }
      response.writeHead(upstream.status, filteredHeaders(upstream.headers, cookiesAllowed));
      response.end(upstream.body);
    } catch {
      respond(response, 502, "Upstream request was blocked or failed.");
    }
  }

  async function handleConnect(request: IncomingMessage, client: Duplex, head: Buffer): Promise<void> {
    if (!reserveConnection()) { rejectTunnel(client, 429); return; }
    let destination: URL;
    try { destination = new URL(`https://${request.url ?? ""}`); } catch { rejectTunnel(client, 400); return; }
    if (destination.port && destination.port !== "443") { rejectTunnel(client, 403); return; }
    try {
      const validated = await validatePublicUrl(destination.toString(), options);
      if (!options.allowLocalTargets && validated.url.port && validated.url.port !== "443") { rejectTunnel(client, 403); return; }
      const upstream = createConnection({ host: validated.address.address, port: Number(destination.port || 443), family: validated.address.family });
      sockets.add(client); sockets.add(upstream);
      let transferred = 0;
      let ended = false;
      const terminate = () => {
        if (ended) return;
        ended = true;
        client.destroy(); upstream.destroy(); sockets.delete(client); sockets.delete(upstream);
      };
      const meter = (chunk: Buffer) => {
        transferred += chunk.length;
        if (transferred > options.maxResponseBytes || !reserveBytes(chunk.length)) { terminate(); return false; }
        return true;
      };
      const timer = setTimeout(terminate, options.timeoutMs);
      timer.unref();
      upstream.once("connect", () => {
        if (ended) return;
        client.write("HTTP/1.1 200 Connection Established\r\n\r\n");
        if (head.length) upstream.write(head);
        client.on("data", (chunk: Buffer) => { if (meter(chunk)) upstream.write(chunk); });
        upstream.on("data", (chunk: Buffer) => { if (meter(chunk)) client.write(chunk); });
        client.once("close", terminate);
        upstream.once("close", terminate);
        client.once("error", terminate);
        upstream.once("error", terminate);
      });
      upstream.once("error", () => { if (!ended) rejectTunnel(client, 502); terminate(); });
      client.once("close", () => clearTimeout(timer));
      client.once("error", terminate);
    } catch {
      rejectTunnel(client, 403);
    }
  }

  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => { server.removeListener("error", reject); resolve(); });
  });
  const address = server.address();
  if (!address || typeof address === "string") throw new Error("Egress proxy did not bind to a local TCP port.");
  return {
    url: `http://127.0.0.1:${address.port}`,
    close: async () => {
      if (closed) return;
      closed = true;
      for (const socket of sockets) socket.destroy();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    },
  };
}

function filteredHeaders(headers: IncomingMessage["headers"], allowCookies: boolean): Record<string, string | string[]> {
  const safe: Record<string, string | string[]> = {};
  for (const [name, value] of Object.entries(headers)) {
    if (name.toLowerCase() === "set-cookie" && allowCookies && value !== undefined) { safe[name] = value; continue; }
    if (omittedHeaders.has(name.toLowerCase()) || value === undefined || Array.isArray(value)) continue;
    safe[name] = value;
  }
  return safe;
}
async function readRequestBody(request: IncomingMessage, maxBytes: number): Promise<Buffer> {
  const chunks: Buffer[] = []; let total = 0;
  for await (const chunk of request) {
    const bytes = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk as Uint8Array);
    total += bytes.length;
    if (total > maxBytes) throw new Error("request_too_large");
    chunks.push(bytes);
  }
  return Buffer.concat(chunks, total);
}
function respond(response: ServerResponse, status: number, message: string): void {
  response.writeHead(status, { "content-type": "text/plain; charset=utf-8", "cache-control": "no-store" });
  response.end(message);
}
function rejectTunnel(socket: Duplex, status: number): void {
  if (socket.destroyed) return;
  socket.end(`HTTP/1.1 ${status} Blocked\r\nConnection: close\r\nContent-Length: 0\r\n\r\n`);
}
