export type TMcpToolCall = { tool: string | null };

export type TMcpToolEvaluation = {
  allowed: boolean;
  reason?: string;
  calls: TMcpToolCall[];
};

const HEADER_NAME_PATTERN = /^[A-Za-z0-9!#$%&'*+.^_`|~-]+$/;
const FORBIDDEN_VALUE_PATTERN = /[\r\n\0]/;

const PROXY_MANAGED_HEADERS = new Set([
  "host",
  "content-length",
  "content-type",
  "connection",
  "transfer-encoding",
  "upgrade",
  "te",
  "trailer",
  "proxy-authorization",
  "proxy-connection",
  "keep-alive"
]);

export const evaluateMcpToolCalls = (rawBody: string, allowedTools: string[] | null): TMcpToolEvaluation => {
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawBody);
  } catch {
    if (!allowedTools) return { allowed: true, calls: [] };
    return { allowed: false, reason: "The MCP request body is not valid JSON-RPC.", calls: [] };
  }

  const messages: unknown[] = Array.isArray(parsed) ? parsed : [parsed];
  const calls: TMcpToolCall[] = [];
  let denied: string | undefined;

  messages.forEach((message) => {
    if (typeof message !== "object" || message === null) return;
    const { method, params } = message as { method?: unknown; params?: unknown };
    if (method !== "tools/call") return;

    const name = typeof params === "object" && params !== null ? (params as { name?: unknown }).name : undefined;
    const tool = typeof name === "string" && name ? name : null;
    calls.push({ tool });

    if (!allowedTools || denied) return;
    if (tool === null) {
      denied = "An MCP tools/call request did not name a tool.";
    } else if (!allowedTools.includes(tool)) {
      denied = `MCP tool '${tool}' is not in the allowed tools of this service.`;
    }
  });

  return denied ? { allowed: false, reason: denied, calls } : { allowed: true, calls };
};

export const validateMcpServerUrl = (
  rawUrl: string
): { ok: true; host: string; port: number } | { ok: false; reason: string } => {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return { ok: false, reason: "The MCP server URL is not a valid URL." };
  }
  if (parsed.protocol !== "https:") return { ok: false, reason: "The MCP server URL must use https://." };
  if (parsed.username || parsed.password) {
    return { ok: false, reason: "The MCP server URL must not contain a username or password." };
  }
  if (parsed.search || parsed.hash) {
    return { ok: false, reason: "The MCP server URL must not contain a query string or fragment." };
  }
  return { ok: true, host: parsed.hostname, port: parsed.port ? Number(parsed.port) : 443 };
};

export const validateMcpCustomHeaders = (
  headers: Record<string, string>,
  credentialHeaderName: string
): { ok: true } | { ok: false; reason: string } => {
  const credentialName = credentialHeaderName.toLowerCase();
  const offending = Object.entries(headers).find(([name, value]) => {
    const lower = name.toLowerCase();
    return (
      !HEADER_NAME_PATTERN.test(name) ||
      FORBIDDEN_VALUE_PATTERN.test(value) ||
      lower === credentialName ||
      PROXY_MANAGED_HEADERS.has(lower)
    );
  });
  if (!offending) return { ok: true };
  return {
    ok: false,
    reason: `The header '${offending[0]}' is not allowed: it is invalid, carries the credential, or is set by the proxy.`
  };
};

export const findBundleHostConflict = (
  services: Array<{ id: string; name: string; serviceType: "http" | "mcp"; allowedHosts: string[] }>
): { host: string; names: [string, string] } | null => {
  const seen = new Map<string, { name: string; serviceType: "http" | "mcp" }>();
  for (const service of services) {
    for (const rawHost of service.allowedHosts) {
      const host = rawHost.toLowerCase();
      const previous = seen.get(host);
      if (previous && (previous.serviceType === "mcp" || service.serviceType === "mcp")) {
        return { host, names: [previous.name, service.name] };
      }
      if (!previous) seen.set(host, { name: service.name, serviceType: service.serviceType });
    }
  }
  return null;
};
