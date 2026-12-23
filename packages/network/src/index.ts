import { lookup as systemLookup } from "node:dns";
import { BlockList, isIP, type LookupFunction } from "node:net";
import { request as httpRequest } from "node:http";
import { request as httpsRequest } from "node:https";
import type { IncomingHttpHeaders } from "node:http";
export { createPinnedEgressProxy, type PinnedEgressProxy } from "./proxy.js";

export type ResolvedAddress = { address: string; family: number };
export type ResolveAll = (host: string) => Promise<ResolvedAddress[]>;
export type SafeUrlOptions = { allowLocalTargets?: boolean; resolveAll?: ResolveAll };
export type SafeResponse = { url: string; status: number; headers: IncomingHttpHeaders; body: Buffer; redirects: string[] };

const blockedV4 = new BlockList();
const blockedV6 = new BlockList();
for (const [address, prefix] of [
  ["0.0.0.0", 8], ["10.0.0.0", 8], ["100.64.0.0", 10], ["127.0.0.0", 8], ["169.254.0.0", 16], ["172.16.0.0", 12],
  ["192.0.0.0", 24], ["192.0.2.0", 24], ["192.88.99.0", 24], ["192.168.0.0", 16], ["198.18.0.0", 15], ["198.51.100.0", 24],
  ["203.0.113.0", 24], ["224.0.0.0", 4], ["240.0.0.0", 4],
] as const) blockedV4.addSubnet(address, prefix, "ipv4");
for (const [address, prefix] of [
  ["::", 128], ["::1", 128], ["::ffff:0:0", 96], ["64:ff9b::", 96], ["64:ff9b:1::", 48], ["100::", 64], ["2001::", 23],
  ["2001:db8::", 32], ["2002::", 16], ["fc00::", 7], ["fe80::", 10], ["ff00::", 8],
] as const) blockedV6.addSubnet(address, prefix, "ipv6");

const defaultResolve: ResolveAll = (host) => new Promise((resolve, reject) => {
  const lookup = systemLookup as LookupFunction;
  lookup(host, { all: true }, (error, addresses) => {
    if (error) reject(error);
    else resolve(addresses as ResolvedAddress[]);
  });
});

export class UnsafeDestinationError extends Error {
  constructor(readonly reason: "scheme" | "credentials" | "port" | "host" | "address" | "resolution" | "redirect" | "size" | "timeout") {
    super(`Outbound destination rejected: ${reason}`);
    this.name = "UnsafeDestinationError";
  }
}

export function isPublicAddress(address: string): boolean {
  const family = isIP(address);
  if (family === 4) return !blockedV4.check(address, "ipv4");
  if (family === 6) return !blockedV6.check(address, "ipv6");
  return false;
}

export async function validatePublicUrl(raw: string, options: SafeUrlOptions = {}): Promise<{ url: URL; address: ResolvedAddress }> {
  let url: URL;
  try { url = new URL(raw); } catch { throw new UnsafeDestinationError("host"); }
  if (url.protocol !== "http:" && url.protocol !== "https:") throw new UnsafeDestinationError("scheme");
  if (url.username || url.password) throw new UnsafeDestinationError("credentials");
  if (url.port && url.port !== "80" && url.port !== "443" && !options.allowLocalTargets) throw new UnsafeDestinationError("port");
  if (!url.hostname) throw new UnsafeDestinationError("host");
  const host = url.hostname.startsWith("[") && url.hostname.endsWith("]") ? url.hostname.slice(1, -1) : url.hostname;
  if (isIP(host)) {
    if (!options.allowLocalTargets && !isPublicAddress(host)) throw new UnsafeDestinationError("address");
    return { url, address: { address: host, family: isIP(host) } };
  }
  let addresses: ResolvedAddress[];
  try { addresses = await (options.resolveAll ?? defaultResolve)(host); } catch { throw new UnsafeDestinationError("resolution"); }
  if (addresses.length === 0) throw new UnsafeDestinationError("resolution");
  if (!options.allowLocalTargets && addresses.some(({ address }) => !isPublicAddress(address))) throw new UnsafeDestinationError("address");
  const address = addresses[0];
  if (!address) throw new UnsafeDestinationError("resolution");
  return { url, address };
}

export async function safeGet(raw: string, options: SafeUrlOptions & { signal?: AbortSignal; maxBytes?: number; maxRedirects?: number; timeoutMs?: number; headers?: Record<string, string> } = {}): Promise<SafeResponse> {
  const maxBytes = options.maxBytes ?? 1_000_000;
  const maxRedirects = options.maxRedirects ?? 3;
  const timeoutMs = options.timeoutMs ?? 12_000;
  let current = raw;
  const redirects: string[] = [];
  for (let hop = 0; hop <= maxRedirects; hop++) {
    const { url, address } = await validatePublicUrl(current, options);
    const response = await requestPinned(url, address, { ...(options.signal ? { signal: options.signal } : {}), maxBytes, timeoutMs, method: "GET", ...(options.headers ? { headers: options.headers } : {}) });
    const location = response.headers.location;
    if (response.status >= 300 && response.status < 400 && location) {
      if (hop === maxRedirects) throw new UnsafeDestinationError("redirect");
      let next: URL;
      try { next = new URL(location, url); } catch { throw new UnsafeDestinationError("redirect"); }
      current = next.toString();
      redirects.push(current);
      continue;
    }
    return { ...response, url: url.toString(), redirects };
  }
  throw new UnsafeDestinationError("redirect");
}

export async function safePost(raw: string, body: Buffer, options: SafeUrlOptions & { contentType: "application/x-www-form-urlencoded" | "application/json"; headers?: Record<string, string>; signal?: AbortSignal; maxBytes?: number; maxRequestBytes?: number; timeoutMs?: number }): Promise<SafeResponse> {
  if (body.length > (options.maxRequestBytes ?? 16_384)) throw new UnsafeDestinationError("size");
  const { url, address } = await validatePublicUrl(raw, options);
  const response = await requestPinned(url, address, { ...(options.signal ? { signal: options.signal } : {}), maxBytes: options.maxBytes ?? 1_000_000, timeoutMs: options.timeoutMs ?? 12_000, method: "POST", body, ...(options.headers ? { headers: options.headers } : {}), contentType: options.contentType });
  return { ...response, url: url.toString(), redirects: [] };
}

function requestPinned(url: URL, address: ResolvedAddress, options: { signal?: AbortSignal; maxBytes: number; timeoutMs: number; method: "GET" | "POST"; body?: Buffer; headers?: Record<string, string>; contentType?: string }): Promise<Omit<SafeResponse, "url" | "redirects">> {
  return new Promise((resolve, reject) => {
    let settled = false;
    const fail = (error: Error) => { if (!settled) { settled = true; reject(error); } };
    if (options.signal?.aborted) { fail(new Error("Request cancelled")); return; }
    const requestFn = url.protocol === "https:" ? httpsRequest : httpRequest;
    const lookup: LookupFunction = (_hostname, lookupOptions, callback) => {
      if (lookupOptions.all) { callback(null, [address]); return; }
      callback(null, address.address, address.family);
    };
    const req = requestFn(url, {
      method: options.method, agent: false, lookup,
      headers: { "user-agent": "BugMeter/0.1 (authorized test scan)", accept: "text/html,application/xhtml+xml,application/json;q=0.8,*/*;q=0.1", "accept-encoding": "identity", ...(options.contentType ? { "content-type": options.contentType } : {}), ...(options.body ? { "content-length": String(options.body.length) } : {}), ...(options.headers ?? {}) },
    }, (res) => {
      const chunks: Buffer[] = [];
      let bytes = 0;
      res.on("data", (chunk: Buffer | string) => {
        const data = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
        bytes += data.length;
        if (bytes > options.maxBytes) {
          const error = new UnsafeDestinationError("size");
          fail(error);
          req.destroy(error);
          return;
        }
        chunks.push(data);
      });
      res.on("end", () => {
        if (settled) return;
        settled = true;
        resolve({ status: res.statusCode ?? 0, headers: res.headers, body: Buffer.concat(chunks, bytes) });
      });
      res.on("error", (error) => fail(error));
    });
    const timer = setTimeout(() => { req.destroy(new UnsafeDestinationError("timeout")); }, options.timeoutMs);
    timer.unref();
    options.signal?.addEventListener("abort", () => req.destroy(new Error("Request cancelled")), { once: true });
    req.on("error", (error) => fail(error));
    req.on("close", () => clearTimeout(timer));
    req.end(options.body);
  });
}
