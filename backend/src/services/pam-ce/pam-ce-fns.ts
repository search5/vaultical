import crypto from "node:crypto";

import { BadRequestError } from "@app/lib/errors";

import {
  TPamAccountPolicyConfig,
  TPamDevicePosturePolicyRow,
  TPamDevicePostureSnapshot,
  TPamResourceType,
  TPamSessionRow
} from "./pam-ce-types";

export const PAM_MAX_DB_RECORDING_BYTES = 10 * 1024 * 1024;

export const DEFAULT_PORT_BY_RESOURCE_TYPE: Record<TPamResourceType, number> = {
  postgres: 5432,
  mysql: 3306,
  redis: 6379,
  mongodb: 27017,
  mssql: 1433,
  clickhouse: 8123,
  cubrid: 33000,
  kubernetes: 6443,
  ssh: 22,
  web: 443,
  rdp: 3389,
  active_directory: 636
};

export const validateResourceHostAndPort = (host: string, port: number) => {
  const trimmedHost = host.trim();
  if (!trimmedHost || trimmedHost.length > 512) {
    throw new BadRequestError({ message: "Resource host must be a non-empty hostname or IP." });
  }
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new BadRequestError({ message: "Resource port must be an integer between 1 and 65535." });
  }
  return { host: trimmedHost, port };
};

export const generateStrongPassword = (length = 28): string => {
  const safeLen = Math.min(Math.max(16, length), 128);
  const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^*_-+=";
  const bytes = crypto.randomBytes(safeLen);
  let out = "";
  for (let i = 0; i < safeLen; i += 1) {
    out += alphabet[bytes[i] % alphabet.length];
  }
  return out;
};

export const classifySqlStatement = (sql: string): string => {
  const cleaned = sql
    .replace(/\/\*[\s\S]*?\*\//g, " ")
    .replace(/--[^\n]*/g, " ")
    .trim();
  const firstWord = cleaned.split(/\s+/)[0]?.toUpperCase() || "UNKNOWN";
  return firstWord;
};

export const isSqlStatementBlocked = (
  sql: string,
  policy: TPamAccountPolicyConfig | null | undefined
): { blocked: boolean; reason?: string } => {
  const normalized = sql
    .replace(/\/\*[\s\S]*?\*\//g, " ")
    .replace(/--[^\n]*/g, " ")
    .trim();

  if (policy?.blockDropDatabase !== false) {
    if (/\bDROP\s+DATABASE\b/i.test(normalized)) {
      return { blocked: true, reason: "DROP DATABASE is blocked by PAM account policy." };
    }
    if (/^\s*(FLUSHALL|FLUSHDB)\b/i.test(normalized)) {
      return { blocked: true, reason: "Redis FLUSHALL/FLUSHDB is blocked by PAM account policy." };
    }
    if (/"dropDatabase"\s*:/i.test(normalized)) {
      return { blocked: true, reason: "MongoDB dropDatabase is blocked by PAM account policy." };
    }
    if (/^\s*DELETE\s+\/api\/v1\/namespaces\b/i.test(normalized)) {
      return {
        blocked: true,
        reason: "Kubernetes namespace deletion is blocked by PAM account policy."
      };
    }
  }

  if (Array.isArray(policy?.blockedSqlPatterns)) {
    for (const rawPattern of policy.blockedSqlPatterns) {
      const pattern = rawPattern.trim();
      if (!pattern) continue;
      try {
        const regex = new RegExp(pattern, "i");
        if (regex.test(normalized)) {
          return {
            blocked: true,
            reason: `SQL statement matched blocked policy pattern: ${pattern}`
          };
        }
      } catch {
        // Ignore invalid regex patterns in user config
      }
    }
  }

  return { blocked: false };
};

const compareSemver = (actual: string, minimum: string): number => {
  const aParts = actual.split(".").map((p) => Number.parseInt(p, 10) || 0);
  const bParts = minimum.split(".").map((p) => Number.parseInt(p, 10) || 0);
  const maxLen = Math.max(aParts.length, bParts.length);
  for (let i = 0; i < maxLen; i += 1) {
    const a = aParts[i] ?? 0;
    const b = bParts[i] ?? 0;
    if (a > b) return 1;
    if (a < b) return -1;
  }
  return 0;
};

export const evaluateDevicePosture = (
  snapshot: TPamDevicePostureSnapshot | undefined,
  policies: TPamDevicePosturePolicyRow[]
): { compliant: boolean; violations: string[] } => {
  const activePolicies = policies.filter((p) => p.isActive);
  if (activePolicies.length === 0) {
    return { compliant: true, violations: [] };
  }

  const violations: string[] = [];
  const data = snapshot ?? {};

  for (const policy of activePolicies) {
    const { rules } = policy;
    if (Array.isArray(rules.allowedOs) && rules.allowedOs.length > 0) {
      const actualOs = (data.os ?? "").trim().toLowerCase();
      const allowed = rules.allowedOs.map((o) => o.trim().toLowerCase());
      if (!actualOs || !allowed.includes(actualOs)) {
        violations.push(`[${policy.name}] OS '${data.os || "unknown"}' is not in allowed list (${rules.allowedOs.join(", ")})`);
      }
    }
    if (rules.minOsVersion) {
      if (!data.osVersion || compareSemver(data.osVersion, rules.minOsVersion) < 0) {
        violations.push(`[${policy.name}] OS version '${data.osVersion || "unknown"}' is below minimum '${rules.minOsVersion}'`);
      }
    }
    if (rules.requireDiskEncryption && !data.diskEncrypted) {
      violations.push(`[${policy.name}] Disk encryption is required`);
    }
    if (rules.requireFirewall && !data.firewallEnabled) {
      violations.push(`[${policy.name}] Firewall must be enabled`);
    }
    if (rules.requireMtlsCert && !data.mtlsCertValid) {
      violations.push(`[${policy.name}] Valid mTLS device certificate is required`);
    }
  }

  return { compliant: violations.length === 0, violations };
};

export const buildAsciicastV2 = (
  events: Array<{ timeSec: number; stream: "o" | "i"; data: string }>,
  width = 120,
  height = 36,
  timestamp = Math.floor(Date.now() / 1000)
): string => {
  const header = JSON.stringify({ version: 2, width, height, timestamp });
  const lines = [header];
  for (const ev of events) {
    lines.push(JSON.stringify([Number(ev.timeSec.toFixed(3)), ev.stream, ev.data]));
  }
  return `${lines.join("\n")}\n`;
};

export const parseAsciicastV2 = (
  raw: string
): {
  header: { version: number; width: number; height: number; timestamp: number };
  events: Array<{ timeSec: number; stream: "o" | "i"; data: string }>;
} => {
  const lines = raw
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean);
  if (lines.length === 0) {
    throw new BadRequestError({ message: "Empty asciicast recording payload." });
  }
  const header = JSON.parse(lines[0]) as {
    version: number;
    width: number;
    height: number;
    timestamp: number;
  };
  const events: Array<{ timeSec: number; stream: "o" | "i"; data: string }> = [];
  for (let i = 1; i < lines.length; i += 1) {
    const parsed = JSON.parse(lines[i]) as [number, "o" | "i", string];
    if (Array.isArray(parsed) && parsed.length >= 3) {
      events.push({ timeSec: parsed[0], stream: parsed[1], data: parsed[2] });
    }
  }
  return { header, events };
};

const escapeCsvField = (value: string | null | undefined): string => {
  const str = value ?? "";
  if (/[",\r\n]/.test(str)) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
};

export const formatSessionsCsv = (sessions: TPamSessionRow[]): string => {
  const headers = [
    "id",
    "orgId",
    "accountId",
    "userId",
    "protocol",
    "status",
    "clientIp",
    "startedAt",
    "endedAt",
    "expiresAt"
  ];
  const rows = [headers.join(",")];
  for (const s of sessions) {
    rows.push(
      [
        s.id,
        s.orgId,
        s.accountId,
        s.userId,
        s.protocol,
        s.status,
        s.clientIp ?? "",
        s.startedAt.toISOString(),
        s.endedAt ? s.endedAt.toISOString() : "",
        s.expiresAt.toISOString()
      ]
        .map(escapeCsvField)
        .join(",")
    );
  }
  return `${rows.join("\n")}\n`;
};
