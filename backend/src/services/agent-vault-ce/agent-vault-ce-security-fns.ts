import crypto from "node:crypto";
import net from "node:net";

const buildBlockList = (subnets: Array<[string, number, "ipv4" | "ipv6"]>) => {
  const list = new net.BlockList();
  for (const [addr, prefix, family] of subnets) list.addSubnet(addr, prefix, family);
  return list;
};

const METADATA_BLOCKLIST = buildBlockList([
  ["169.254.169.254", 32, "ipv4"],
  ["169.254.170.2", 32, "ipv4"],
  ["fd00:ec2::254", 128, "ipv6"]
]);

const PRIVATE_BLOCKLIST = buildBlockList([
  ["0.0.0.0", 8, "ipv4"],
  ["10.0.0.0", 8, "ipv4"],
  ["100.64.0.0", 10, "ipv4"],
  ["127.0.0.0", 8, "ipv4"],
  ["169.254.0.0", 16, "ipv4"],
  ["172.16.0.0", 12, "ipv4"],
  ["192.0.0.0", 24, "ipv4"],
  ["192.168.0.0", 16, "ipv4"],
  ["224.0.0.0", 4, "ipv4"],
  ["240.0.0.0", 4, "ipv4"],
  ["::", 128, "ipv6"],
  ["::1", 128, "ipv6"],
  ["fc00::", 7, "ipv6"],
  ["fe80::", 10, "ipv6"],
  ["ff00::", 8, "ipv6"]
]);

const IPV4_MAPPED_HEX = /^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/;

const normalizeAddress = (raw: string): string => {
  let addr = raw.trim().toLowerCase();
  if (addr.startsWith("[") && addr.endsWith("]")) addr = addr.slice(1, -1);
  const zone = addr.indexOf("%");
  if (zone !== -1) addr = addr.slice(0, zone);
  const mapped = IPV4_MAPPED_HEX.exec(addr);
  if (mapped) {
    const hi = Number.parseInt(mapped[1], 16);
    const lo = Number.parseInt(mapped[2], 16);
    return `${Math.floor(hi / 256)}.${hi % 256}.${Math.floor(lo / 256)}.${lo % 256}`;
  }
  if (addr.startsWith("::ffff:") && net.isIPv4(addr.slice(7))) return addr.slice(7);
  return addr;
};

export const isMetadataAddress = (raw: string): boolean => {
  const addr = normalizeAddress(raw);
  const family = net.isIP(addr);
  if (family === 0) return false;
  return METADATA_BLOCKLIST.check(addr, family === 4 ? "ipv4" : "ipv6");
};

// Fail closed: an address that looks like an IP literal but does not parse is blocked.
// A name that is clearly not an IP literal is a domain and is not judged here.
export const isBlockedAddress = (raw: string, opts: { allowPrivateNetwork: boolean }): boolean => {
  const addr = normalizeAddress(raw);
  if (!addr) return true;
  const family = net.isIP(addr);
  if (family === 0) {
    return /^[0-9.]+$/.test(addr) || addr.includes(":");
  }
  const fam = family === 4 ? "ipv4" : "ipv6";
  if (METADATA_BLOCKLIST.check(addr, fam)) return true;
  if (opts.allowPrivateNetwork) return false;
  return PRIVATE_BLOCKLIST.check(addr, fam);
};

export const isHostAllowed = (hostname: string, port: string, allowedHosts: string[]): boolean => {
  const host = hostname.trim().toLowerCase();
  const patterns = allowedHosts.map((h) => h.trim().toLowerCase()).filter(Boolean);
  if (patterns.length === 0) return false;
  return patterns.some((pattern) => {
    if (pattern === "*") return true;
    if (pattern.startsWith("*.")) {
      const suffix = pattern.slice(1);
      if (!host.endsWith(suffix)) return false;
      const label = host.slice(0, host.length - suffix.length);
      return label.length > 0 && !label.includes(".");
    }
    return host === pattern || (port !== "" && `${host}:${port}` === pattern);
  });
};

const globMatch = (pattern: string, text: string): boolean => {
  let p = 0;
  let t = 0;
  let starP = -1;
  let starT = 0;
  while (t < text.length) {
    if (p < pattern.length && pattern[p] === "*") {
      starP = p;
      starT = t;
      p += 1;
    } else if (p < pattern.length && pattern[p] === text[t]) {
      p += 1;
      t += 1;
    } else if (starP !== -1) {
      p = starP + 1;
      starT += 1;
      t = starT;
    } else {
      return false;
    }
  }
  while (p < pattern.length && pattern[p] === "*") p += 1;
  return p === pattern.length;
};

export const isPathAllowed = (pathname: string, patterns: string[]): boolean => {
  const active = patterns.map((p) => p.trim()).filter(Boolean);
  if (active.length === 0) return true;
  return active.some((pat) => pat === "*" || pat === "/*" || globMatch(pat, pathname));
};

const STRIPPED_AGENT_HEADERS = new Set([
  "host",
  "authorization",
  "content-length",
  "connection",
  "keep-alive",
  "proxy-authenticate",
  "proxy-authorization",
  "proxy-connection",
  "te",
  "trailer",
  "transfer-encoding",
  "upgrade",
  "cookie",
  "forwarded",
  "x-real-ip"
]);

export const buildForwardHeaders = (
  agentHeaders: Record<string, string>,
  injectedHeaders: Record<string, string>
): Record<string, string> => {
  const injectedNames = new Set(Object.keys(injectedHeaders).map((k) => k.toLowerCase()));
  const connectionNominated = new Set<string>();
  for (const [k, v] of Object.entries(agentHeaders)) {
    if (k.toLowerCase() === "connection") {
      for (const token of v.split(",")) {
        const name = token.trim().toLowerCase();
        if (name) connectionNominated.add(name);
      }
    }
  }

  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(agentHeaders)) {
    const lower = k.toLowerCase();
    if (
      STRIPPED_AGENT_HEADERS.has(lower) ||
      lower.startsWith("x-forwarded-") ||
      connectionNominated.has(lower) ||
      injectedNames.has(lower)
    ) {
      continue;
    }
    out[k] = v;
  }
  for (const [k, v] of Object.entries(injectedHeaders)) out[k] = v;
  return out;
};

export const validateWebhookHookUrl = (rawUrl: string): { ok: boolean; reason?: string } => {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return { ok: false, reason: "Webhook hook URL is not a valid URL." };
  }
  if (parsed.protocol !== "https:") {
    return { ok: false, reason: "Webhook hook URL must use https://." };
  }
  if (parsed.username || parsed.password) {
    return { ok: false, reason: "Webhook hook URL must not contain credentials." };
  }
  if (parsed.search || parsed.hash) {
    return { ok: false, reason: "Webhook hook URL must not contain a query string or fragment." };
  }
  return { ok: true };
};

export const signStandardWebhook = (opts: {
  secretBase64: string;
  id: string;
  timestamp: number;
  body: string;
}): string => {
  const mac = crypto
    .createHmac("sha256", Buffer.from(opts.secretBase64, "base64"))
    .update(`${opts.id}.${opts.timestamp}.${opts.body}`)
    .digest("base64");
  return `v1,${mac}`;
};

export const readBodyWithLimit = async (
  body: ReadableStream<Uint8Array> | null,
  maxBytes: number
): Promise<{ ok: true; text: string } | { ok: false }> => {
  if (!body) return { ok: true, text: "" };
  const reader = body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    // eslint-disable-next-line no-await-in-loop
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > maxBytes) {
      // eslint-disable-next-line no-await-in-loop
      await reader.cancel().catch(() => undefined);
      return { ok: false };
    }
    chunks.push(value);
  }
  return { ok: true, text: Buffer.concat(chunks).toString("utf8") };
};

export const sanitizeTargetForLog = (rawUrl: string): string => {
  try {
    const parsed = new URL(rawUrl);
    return `${parsed.protocol}//${parsed.host}${parsed.pathname}`;
  } catch {
    return "[invalid-url]";
  }
};

export type TTemplateSurface = "header" | "path" | "query" | "form" | "json" | "raw";

export const substituteTemplate = (
  template: string,
  surface: TTemplateSurface,
  values: Record<string, string>
): { ok: true; text: string } | { ok: false; reason: string } => {
  let failure: string | null = null;
  const text = template.replace(/\{\{\s*([a-zA-Z0-9_.-]+)\s*\}\}/g, (_match, key: string) => {
    if (failure) return "";
    const value = values[key];
    if (value === undefined) {
      failure = `Template placeholder '${key}' has no value.`;
      return "";
    }
    switch (surface) {
      case "header":
        if (/[\r\n\0]/.test(value)) {
          failure = `Value for '${key}' contains characters that are not allowed in a header.`;
          return "";
        }
        return value;
      case "path":
        return encodeURIComponent(value);
      case "query":
      case "form":
        return new URLSearchParams({ v: value }).toString().slice(2);
      case "json":
        return JSON.stringify(value).slice(1, -1);
      case "raw":
        return value;
      default:
        failure = "Unknown template surface.";
        return "";
    }
  });
  return failure ? { ok: false, reason: failure } : { ok: true, text };
};

export const createSlidingWindowLimiter = (opts: { max: number; windowMs: number; now?: () => number }) => {
  const now = opts.now ?? Date.now;
  const hits = new Map<string, number[]>();
  return {
    hit: (key: string): { allowed: boolean; retryAfterSeconds: number } => {
      const current = now();
      const recent = (hits.get(key) ?? []).filter((t) => current - t < opts.windowMs);
      if (recent.length >= opts.max) {
        hits.set(key, recent);
        const retryMs = opts.windowMs - (current - recent[0]);
        return { allowed: false, retryAfterSeconds: Math.max(1, Math.ceil(retryMs / 1000)) };
      }
      recent.push(current);
      hits.set(key, recent);
      if (hits.size > 10_000) {
        for (const [k, v] of hits) {
          if (v.every((t) => current - t >= opts.windowMs)) hits.delete(k);
        }
      }
      return { allowed: true, retryAfterSeconds: 0 };
    }
  };
};
