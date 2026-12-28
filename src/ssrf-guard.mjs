/**
 * Strict URL validation, SSRF protection, and bounded HTTP fetcher.
 * Zero external dependencies — uses only Node.js built-ins.
 */

import dns from "node:dns/promises";
import net from "node:net";

const BLOCKED_HOSTNAMES = new Set([
  "localhost",
  "localhost.localdomain",
  "metadata.google.internal",
  "metadata.goog",
  "metadata.azure.com",
  "instance-data",
  "broadcasthost",
]);

const BLOCKED_SUFFIXES = [".localhost", ".local", ".internal", ".home.arpa"];

const TRACKING_PARAMS = new Set([
  "utm_source",
  "utm_medium",
  "utm_campaign",
  "utm_term",
  "utm_content",
  "gclid",
  "fbclid",
  "mc_cid",
  "mc_eid",
]);

export function parseIpv4(ip) {
  const parts = ip.split(".");
  if (parts.length !== 4) return null;
  const nums = [];
  for (const p of parts) {
    if (!/^\d{1,3}$/.test(p)) return null;
    const n = Number(p);
    if (n < 0 || n > 255) return null;
    nums.push(n);
  }
  return nums;
}

export function isPrivateIpv4(ip) {
  const p = parseIpv4(ip);
  if (!p) return false;
  const [a, b, c] = p;
  if (a === 0) return true; // 0.0.0.0/8
  if (a === 10) return true; // 10.0.0.0/8 RFC1918
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 CGNAT
  if (a === 127) return true; // 127.0.0.0/8 loopback
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 link-local & cloud metadata
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12 RFC1918
  if (a === 192 && b === 0 && c === 0) return true; // 192.0.0.0/24
  if (a === 192 && b === 0 && c === 2) return true; // 192.0.2.0/24 TEST-NET-1
  if (a === 192 && b === 88 && c === 99) return true; // 192.88.99.0/24 6to4 relay
  if (a === 192 && b === 168) return true; // 192.168.0.0/16 RFC1918
  if (a === 198 && (b === 18 || b === 19)) return true; // 198.18.0.0/15 benchmarking
  if (a === 198 && b === 51 && c === 100) return true; // 198.51.100.0/24 TEST-NET-2
  if (a === 203 && b === 0 && c === 113) return true; // 203.0.113.0/24 TEST-NET-3
  if (a >= 224) return true; // multicast & reserved 224.0.0.0/4+
  return false;
}

function expandIpv6(raw) {
  let addr = raw.toLowerCase();
  const zoneIdx = addr.indexOf("%");
  if (zoneIdx !== -1) addr = addr.slice(0, zoneIdx);

  const lastColon = addr.lastIndexOf(":");
  if (lastColon !== -1 && addr.includes(".")) {
    const v4 = parseIpv4(addr.slice(lastColon + 1));
    if (!v4) return null;
    const hi = ((v4[0] << 8) | v4[1]).toString(16);
    const lo = ((v4[2] << 8) | v4[3]).toString(16);
    addr = `${addr.slice(0, lastColon + 1)}${hi}:${lo}`;
  }

  const sides = addr.split("::");
  if (sides.length > 2) return null;

  const left = sides[0] ? sides[0].split(":").filter(Boolean) : [];
  const right = sides.length === 2 && sides[1] ? sides[1].split(":").filter(Boolean) : [];

  const missing = 8 - (left.length + right.length);
  if (sides.length === 1 && missing !== 0) return null;
  if (sides.length === 2 && missing < 0) return null;

  const full = sides.length === 2 ? [...left, ...Array(missing).fill("0"), ...right] : left;
  if (full.length !== 8) return null;

  const nums = [];
  for (const h of full) {
    if (!/^[0-9a-f]{1,4}$/.test(h)) return null;
    nums.push(parseInt(h, 16));
  }
  return nums;
}

export function isPrivateIpv6(ip) {
  const h = expandIpv6(ip);
  if (!h) return true;
  const isAllZero = (end) => h.slice(0, end).every((v) => v === 0);

  if (isAllZero(8)) return true; // ::
  if (isAllZero(7) && h[7] === 1) return true; // ::1
  if ((h[0] & 0xfe00) === 0xfc00) return true; // fc00::/7 ULA
  if ((h[0] & 0xffc0) === 0xfe80) return true; // fe80::/10 link-local
  if ((h[0] & 0xff00) === 0xff00) return true; // ff00::/8 multicast
  if (h[0] === 0x2001 && h[1] === 0x0db8) return true; // 2001:db8::/32

  if (isAllZero(5) && (h[5] === 0xffff || h[5] === 0)) {
    const v4 = `${h[6] >> 8}.${h[6] & 0xff}.${h[7] >> 8}.${h[7] & 0xff}`;
    return isPrivateIpv4(v4);
  }
  if (h[0] === 0x0064 && h[1] === 0xff9b && h[2] === 0 && h[3] === 0 && h[4] === 0 && h[5] === 0) {
    const v4 = `${h[6] >> 8}.${h[6] & 0xff}.${h[7] >> 8}.${h[7] & 0xff}`;
    return isPrivateIpv4(v4);
  }
  if (h[0] === 0x2002) {
    const v4 = `${h[1] >> 8}.${h[1] & 0xff}.${h[2] >> 8}.${h[2] & 0xff}`;
    return isPrivateIpv4(v4);
  }

  return false;
}

export function isBlockedIp(ip) {
  const family = net.isIP(ip);
  if (family === 4) return isPrivateIpv4(ip);
  if (family === 6) return isPrivateIpv6(ip);
  return false;
}

export function createSsrfError(message) {
  const err = new Error(message);
  err.code = "SSRF_BLOCKED";
  return err;
}

export function normalizeAndValidateUrl(rawUrl, options = {}) {
  const input = String(rawUrl || "").trim();
  if (!input || /[\u0000-\u001f\u007f]/.test(input)) {
    throw createSsrfError(`Invalid URL: ${input || "(empty)"}`);
  }

  let parsed;
  try {
    parsed = new URL(input);
  } catch {
    throw createSsrfError(`Malformed URL: ${input}`);
  }

  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw createSsrfError(`Blocked URL scheme: ${parsed.protocol}`);
  }
  if (parsed.username || parsed.password) {
    throw createSsrfError("URLs containing embedded credentials are blocked");
  }

  const rawHost = parsed.hostname.toLowerCase();
  const bareHost = rawHost.startsWith("[") && rawHost.endsWith("]") ? rawHost.slice(1, -1) : rawHost;
  const hostNoDot = bareHost.replace(/\.+$/, "");

  if (!hostNoDot) {
    throw createSsrfError("URL hostname is empty");
  }
  if (BLOCKED_HOSTNAMES.has(hostNoDot) || BLOCKED_SUFFIXES.some((s) => hostNoDot.endsWith(s))) {
    throw createSsrfError(`Blocked internal hostname: ${hostNoDot}`);
  }
  if (/^(?:0x[0-9a-f]+|\d+)$/i.test(hostNoDot)) {
    throw createSsrfError(`Blocked numeric IP host encoding: ${hostNoDot}`);
  }
  if (isBlockedIp(hostNoDot)) {
    throw createSsrfError(`Blocked private or reserved IP address: ${hostNoDot}`);
  }

  parsed.hash = "";
  if (options.stripTrackingParams !== false) {
    for (const key of [...parsed.searchParams.keys()]) {
      if (TRACKING_PARAMS.has(key.toLowerCase())) {
        parsed.searchParams.delete(key);
      }
    }
  }

  return parsed.toString();
}

export async function assertSafeUrlWithDns(rawUrl, options = {}) {
  const safeUrl = normalizeAndValidateUrl(rawUrl, options);
  const parsed = new URL(safeUrl);
  const bareHost =
    parsed.hostname.startsWith("[") && parsed.hostname.endsWith("]")
      ? parsed.hostname.slice(1, -1)
      : parsed.hostname.replace(/\.+$/, "");

  if (net.isIP(bareHost)) {
    if (isBlockedIp(bareHost)) {
      throw createSsrfError(`Blocked private or reserved IP address: ${bareHost}`);
    }
    return safeUrl;
  }

  const dnsResolver = options.dnsResolver;
  if (dnsResolver === null) return safeUrl;
  const lookup = dnsResolver || ((host) => dns.lookup(host, { all: true, verbatim: true }));

  let records;
  try {
    records = await lookup(bareHost);
  } catch (err) {
    const e = new Error(`DNS resolution failed for ${bareHost}: ${err?.message || err}`);
    e.code = "DNS_ERROR";
    throw e;
  }

  if (!Array.isArray(records) || records.length === 0) {
    const e = new Error(`DNS returned no records for ${bareHost}`);
    e.code = "DNS_ERROR";
    throw e;
  }
  for (const rec of records) {
    if (rec?.address && isBlockedIp(rec.address)) {
      throw createSsrfError(`Hostname ${bareHost} resolved to blocked IP ${rec.address}`);
    }
  }
  return safeUrl;
}

async function readResponseWithLimit(res, maxBytes) {
  const contentLength = Number(res.headers?.get?.("content-length") || 0);
  if (contentLength > maxBytes) {
    const err = new Error(`Response exceeded maxResponseBytes (${contentLength} > ${maxBytes})`);
    err.code = "RESPONSE_TOO_LARGE";
    throw err;
  }

  if (res.body && typeof res.body.getReader === "function") {
    const reader = res.body.getReader();
    const chunks = [];
    let total = 0;
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        total += value.byteLength;
        if (total > maxBytes) {
          await reader.cancel("response_too_large").catch(() => {});
          const err = new Error(`Response exceeded maxResponseBytes (> ${maxBytes})`);
          err.code = "RESPONSE_TOO_LARGE";
          throw err;
        }
        chunks.push(value);
      }
    } finally {
      reader.releaseLock?.();
    }
    return Buffer.concat(chunks.map((c) => Buffer.from(c))).toString("utf8");
  }

  const text = await res.text();
  if (Buffer.byteLength(text, "utf8") > maxBytes) {
    const err = new Error(`Response exceeded maxResponseBytes (> ${maxBytes})`);
    err.code = "RESPONSE_TOO_LARGE";
    throw err;
  }
  return text;
}

export async function safeFetchText(rawUrl, options = {}) {
  const fetchImpl = options.fetchImpl || globalThis.fetch;
  const timeoutMs = Math.max(500, Math.min(25_000, Number(options.timeoutMs) || 10_000));
  const maxBytes = Math.max(1024, Math.min(10_000_000, Number(options.maxResponseBytes) || 3_000_000));
  const maxRedirects = Math.max(0, Math.min(10, Number(options.maxRedirects ?? 5)));
  const userAgent = options.userAgent || "apify-mcp-ecommerce-product-extractor/1.0 (+https://apify.com)";
  const effectiveDnsResolver =
    options.dnsResolver !== undefined ? options.dnsResolver : options.fetchImpl ? null : undefined;

  let currentUrl = rawUrl;
  for (let hop = 0; hop <= maxRedirects; hop += 1) {
    currentUrl = await assertSafeUrlWithDns(currentUrl, {
      dnsResolver: effectiveDnsResolver,
      stripTrackingParams: options.stripTrackingParams,
    });

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(new Error("timeout")), timeoutMs);
    let res;
    try {
      res = await fetchImpl(currentUrl, {
        method: "GET",
        redirect: "manual",
        signal: controller.signal,
        headers: {
          "User-Agent": userAgent,
          Accept:
            options.accept ||
            "application/json,text/html,application/xhtml+xml;q=0.9,text/plain;q=0.5,*/*;q=0.1",
        },
      });
    } catch (err) {
      clearTimeout(timer);
      const isAbort = err?.name === "AbortError" || controller.signal.aborted;
      const wrapped = new Error(isAbort ? `Request timed out after ${timeoutMs}ms` : `Fetch failed: ${err?.message || err}`);
      wrapped.code = isAbort ? "TIMEOUT" : "FETCH_ERROR";
      throw wrapped;
    }

    try {
      if (res.status >= 300 && res.status < 400) {
        const location = res.headers?.get?.("location");
        if (!location) {
          const err = new Error(`Redirect HTTP ${res.status} without Location header`);
          err.code = "BAD_REDIRECT";
          throw err;
        }
        if (hop === maxRedirects) {
          const err = new Error(`Exceeded maximum redirects (${maxRedirects})`);
          err.code = "TOO_MANY_REDIRECTS";
          throw err;
        }
        currentUrl = new URL(location, currentUrl).toString();
        continue;
      }

      if (!res.ok) {
        const err = new Error(`HTTP ${res.status} fetching ${currentUrl}`);
        err.code = "HTTP_ERROR";
        err.status = res.status;
        throw err;
      }

      const contentType = String(res.headers?.get?.("content-type") || "").toLowerCase();
      const body = await readResponseWithLimit(res, maxBytes);
      return { url: currentUrl, status: res.status, contentType, body };
    } finally {
      clearTimeout(timer);
    }
  }

  throw new Error(`Exceeded maximum redirects (${maxRedirects})`);
}

export async function mapWithConcurrency(items, concurrency, fn) {
  const results = new Array(items.length);
  let nextIdx = 0;
  const workerCount = Math.max(1, Math.min(concurrency, items.length || 1));

  const workers = Array.from({ length: workerCount }, async () => {
    while (true) {
      const idx = nextIdx;
      nextIdx += 1;
      if (idx >= items.length) break;
      results[idx] = await fn(items[idx], idx);
    }
  });
  await Promise.all(workers);
  return results;
}
