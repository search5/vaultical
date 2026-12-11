import crypto from "node:crypto";
import net from "node:net";

import { isBlockedAddress, isHostAllowed, isMetadataAddress, isPathAllowed } from "./agent-vault-ce-security-fns";
import { TAvCredentialPayload, TAvHookRow, TAvSessionLogRow } from "./agent-vault-ce-types";

export const hashSessionToken = (rawToken: string): string =>
  crypto.createHash("sha256").update(rawToken).digest("hex");

export const generateAgentSessionToken = () => {
  const raw = `av_sess_${crypto.randomBytes(24).toString("hex")}`;
  return {
    rawToken: raw,
    tokenPrefix: raw.slice(0, 14),
    tokenHash: hashSessionToken(raw)
  };
};

export const validateTargetUrlSsrf = (
  targetUrl: string,
  opts: {
    allowedHosts: string[];
    allowedMethods: string[];
    allowedPathPatterns: string[];
    allowPrivateNetwork: boolean;
    method: string;
  }
): { allowed: boolean; reason?: string; parsedUrl?: URL } => {
  let parsed: URL;
  try {
    parsed = new URL(targetUrl);
  } catch {
    return { allowed: false, reason: "Invalid target URL." };
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    return { allowed: false, reason: `Disallowed protocol '${parsed.protocol}'.` };
  }

  const hostLower = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, "");
  if (isMetadataAddress(hostLower) || hostLower === "metadata.google.internal") {
    return { allowed: false, reason: "Access to cloud metadata endpoints is strictly blocked." };
  }

  if (!isHostAllowed(hostLower, parsed.port, opts.allowedHosts)) {
    return {
      allowed: false,
      reason: `Host '${parsed.hostname}' is not in the credential's allowedHosts policy. An empty allowedHosts list denies every host.`
    };
  }

  const methodUpper = opts.method.toUpperCase();
  const allowedMethods = opts.allowedMethods.map((m) => m.trim().toUpperCase()).filter(Boolean);
  if (allowedMethods.length > 0 && !allowedMethods.includes("*") && !allowedMethods.includes(methodUpper)) {
    return { allowed: false, reason: `HTTP method '${methodUpper}' is not permitted by policy.` };
  }

  if (!isPathAllowed(parsed.pathname, opts.allowedPathPatterns)) {
    return {
      allowed: false,
      reason: `Path '${parsed.pathname}' is not permitted by allowedPathPatterns.`
    };
  }

  if (net.isIP(hostLower) !== 0 || /^[0-9.]+$/.test(hostLower)) {
    if (isBlockedAddress(hostLower, { allowPrivateNetwork: opts.allowPrivateNetwork })) {
      return {
        allowed: false,
        reason: `Address '${hostLower}' is blocked by the network policy unless allowPrivateNetwork is enabled.`
      };
    }
  }

  return { allowed: true, parsedUrl: parsed };
};

export const extractSecretsForLeakMasking = (payload: TAvCredentialPayload): string[] => {
  const secrets: string[] = [];
  if (payload.apiKey && payload.apiKey.length >= 6) secrets.push(payload.apiKey);
  if (payload.token && payload.token.length >= 6) secrets.push(payload.token);
  if (payload.password && payload.password.length >= 6) secrets.push(payload.password);
  if (payload.clientSecret && payload.clientSecret.length >= 6) secrets.push(payload.clientSecret);
  if (payload.customHeaders) {
    for (const val of Object.values(payload.customHeaders)) {
      if (typeof val === "string" && val.length >= 6) secrets.push(val);
    }
  }
  return secrets;
};

export const redactLeakedSecrets = (text: string, secrets: string[]): { text: string; redactedCount: number } => {
  let out = text;
  let redactedCount = 0;
  for (const secret of secrets) {
    if (secret && out.includes(secret)) {
      out = out.split(secret).join("[REDACTED_BY_AGENT_VAULT]");
      redactedCount += 1;
    }
  }
  return { text: out, redactedCount };
};

const PII_PATTERNS: Array<{ label: string; regex: RegExp; replacement: string }> = [
  {
    label: "email",
    regex: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g,
    replacement: "[REDACTED_EMAIL]"
  },
  {
    label: "ssn",
    regex: /\b\d{3}-\d{2}-\d{4}\b/g,
    replacement: "[REDACTED_SSN]"
  },
  {
    label: "credit_card",
    regex: /\b(?:\d[ -]*?){13,16}\b/g,
    replacement: "[REDACTED_CARD]"
  },
  {
    label: "api_key_token",
    regex: /\b(?:sk-[A-Za-z0-9]{16,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})\b/g,
    replacement: "[REDACTED_SECRET]"
  }
];

export const evaluateGuardrailHooks = (
  stage: "pre" | "post",
  hooks: TAvHookRow[],
  text: string
): { blocked: boolean; reason?: string; transformedText: string; notes: string[] } => {
  const activeHooks = hooks
    .filter((h) => h.isActive && h.stage === stage)
    .sort((a, b) => a.priority - b.priority);

  let current = text;
  const notes: string[] = [];

  for (const hook of activeHooks) {
    if (hook.hookType === "pii_redact") {
      for (const p of PII_PATTERNS) {
        if (p.regex.test(current)) {
          current = current.replace(p.regex, p.replacement);
          notes.push(`${hook.name}: redacted ${p.label}`);
        }
        p.regex.lastIndex = 0;
      }
    } else if (hook.hookType === "regex_block") {
      const pattern = typeof hook.config.pattern === "string" ? hook.config.pattern : "";
      if (pattern) {
        try {
          const rx = new RegExp(pattern, "i");
          if (rx.test(current)) {
            return {
              blocked: true,
              reason: `Blocked by ${stage}-hook '${hook.name}' (pattern matched: ${pattern})`,
              transformedText: current,
              notes: [...notes, `${hook.name}: blocked`]
            };
          }
        } catch {
          // ignore invalid regex
        }
      }
    } else if (hook.hookType === "approval" && stage === "pre") {
      return {
        blocked: true,
        reason: `Action requires human approval via hook '${hook.name}'.`,
        transformedText: current,
        notes: [...notes, `${hook.name}: approval required`]
      };
    }
  }

  return { blocked: false, transformedText: current, notes };
};

export const parseLlmUsageFromResponse = (
  responseBody: string
): {
  provider: string;
  model: string | null;
  promptTokens: number;
  completionTokens: number;
  totalTokens: number;
  estimatedCostMicroUsd: number;
} => {
  try {
    const json = JSON.parse(responseBody) as {
      model?: string;
      usage?: {
        prompt_tokens?: number;
        completion_tokens?: number;
        total_tokens?: number;
        input_tokens?: number;
        output_tokens?: number;
      };
      usageMetadata?: {
        promptTokenCount?: number;
        candidatesTokenCount?: number;
        totalTokenCount?: number;
      };
    };

    const model = typeof json.model === "string" ? json.model : null;
    if (json.usage) {
      const promptTokens = Number(json.usage.prompt_tokens ?? json.usage.input_tokens ?? 0);
      const completionTokens = Number(
        json.usage.completion_tokens ?? json.usage.output_tokens ?? 0
      );
      const totalTokens = Number(json.usage.total_tokens ?? promptTokens + completionTokens);
      const provider = json.usage.input_tokens !== undefined ? "anthropic" : "openai";
      // Conservative blended estimate: $2.50 / 1M input, $10 / 1M output -> micro-USD
      const estimatedCostMicroUsd = Math.round(promptTokens * 2.5 + completionTokens * 10);
      return { provider, model, promptTokens, completionTokens, totalTokens, estimatedCostMicroUsd };
    }
    if (json.usageMetadata) {
      const promptTokens = Number(json.usageMetadata.promptTokenCount ?? 0);
      const completionTokens = Number(json.usageMetadata.candidatesTokenCount ?? 0);
      const totalTokens = Number(
        json.usageMetadata.totalTokenCount ?? promptTokens + completionTokens
      );
      const estimatedCostMicroUsd = Math.round(promptTokens * 1.25 + completionTokens * 5);
      return {
        provider: "gemini",
        model,
        promptTokens,
        completionTokens,
        totalTokens,
        estimatedCostMicroUsd
      };
    }
  } catch {
    // Non-JSON or non-LLM response
  }

  return {
    provider: "http",
    model: null,
    promptTokens: 0,
    completionTokens: 0,
    totalTokens: 0,
    estimatedCostMicroUsd: 0
  };
};

export const formatAgentLogsCsv = (logs: TAvSessionLogRow[]): string => {
  const header = "id,sessionId,method,targetUrl,statusCode,latencyMs,decision,hookNotes,createdAt";
  const rows = logs.map((l) => {
    const safeUrl = `"${l.targetUrl.replace(/"/g, '""')}"`;
    const safeNotes = `"${(l.hookNotes || "").replace(/"/g, '""')}"`;
    return [
      l.id,
      l.sessionId,
      l.method,
      safeUrl,
      l.statusCode ?? "",
      l.latencyMs,
      l.decision,
      safeNotes,
      new Date(l.createdAt).toISOString()
    ].join(",");
  });
  return `${header}\n${rows.join("\n")}\n`;
};
