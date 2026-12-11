import crypto from "node:crypto";

import {
  SCIM_SCHEMAS,
  TScimGroupRecord,
  TScimUserPayload,
  TScimUserRecord
} from "./scim-ce-types";

export const hashScimToken = (rawToken: string): string =>
  crypto.createHash("sha256").update(rawToken).digest("hex");

export const generateScimToken = (): {
  rawToken: string;
  tokenPrefix: string;
  tokenHash: string;
} => {
  const secret = crypto.randomBytes(32).toString("hex");
  const rawToken = `scim_ce_${secret}`;
  return {
    rawToken,
    tokenPrefix: rawToken.slice(0, 14),
    tokenHash: hashScimToken(rawToken)
  };
};

export const parseScimFilter = (
  filter?: string | null
): { attr: string; value: string } | null => {
  if (!filter || !filter.trim()) return null;
  const match = filter.trim().match(/^([a-zA-Z0-9_.]+)\s+eq\s+"((?:\\.|[^"\\])*)"$/i);
  if (!match) return null;
  const [, rawAttr, rawVal] = match;
  return {
    attr: rawAttr.toLowerCase(),
    value: rawVal.replace(/\\"/g, '"').replace(/\\\\/g, "\\").trim()
  };
};

export const parseScimMemberRemovalPath = (path?: string): string | null => {
  if (!path) return null;
  const match = path.trim().match(/^members\s*\[\s*value\s+eq\s+"([^"]+)"\s*\]$/i);
  return match ? match[1].trim() : null;
};

export const extractScimEmail = (payload: TScimUserPayload): string | null => {
  const candidates: string[] = [];
  if (typeof payload.userName === "string" && payload.userName.includes("@")) {
    candidates.push(payload.userName);
  }
  if (Array.isArray(payload.emails)) {
    const primary = payload.emails.find((e) => e.primary && typeof e.value === "string");
    if (primary) candidates.push(primary.value);
    for (const entry of payload.emails) {
      if (typeof entry.value === "string") candidates.push(entry.value);
    }
  }
  for (const candidate of candidates) {
    const normalized = candidate.trim().toLowerCase();
    if (/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(normalized)) {
      return normalized;
    }
  }
  return null;
};

export const slugifyGroupName = (displayName: string): string => {
  const base = displayName
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 48);
  return base || `scim-group-${crypto.randomBytes(3).toString("hex")}`;
};

export const parseScimBoolean = (value: unknown): boolean | undefined => {
  if (typeof value === "boolean") return value;
  if (typeof value === "string") {
    const lower = value.trim().toLowerCase();
    if (lower === "true") return true;
    if (lower === "false") return false;
  }
  return undefined;
};

export const formatScimUser = (record: TScimUserRecord, baseUrl: string) => {
  const fullName = [record.firstName, record.lastName].filter(Boolean).join(" ").trim();
  return {
    schemas: [SCIM_SCHEMAS.USER],
    id: record.id,
    ...(record.externalId ? { externalId: record.externalId } : {}),
    userName: record.email,
    name: {
      givenName: record.firstName,
      familyName: record.lastName,
      formatted: fullName || record.email
    },
    displayName: fullName || record.email,
    emails: [
      {
        value: record.email,
        type: "work",
        primary: true
      }
    ],
    active: record.isActive,
    meta: {
      resourceType: "User",
      created: record.createdAt.toISOString(),
      lastModified: record.updatedAt.toISOString(),
      location: `${baseUrl}/Users/${record.id}`
    }
  };
};

export const formatScimGroup = (record: TScimGroupRecord, baseUrl: string) => ({
  schemas: [SCIM_SCHEMAS.GROUP],
  id: record.id,
  ...(record.externalId ? { externalId: record.externalId } : {}),
  displayName: record.name,
  members: record.members.map((m) => ({
    value: m.userId,
    display: m.email,
    $ref: `${baseUrl}/Users/${m.userId}`
  })),
  meta: {
    resourceType: "Group",
    created: record.createdAt.toISOString(),
    lastModified: record.updatedAt.toISOString(),
    location: `${baseUrl}/Groups/${record.id}`
  }
});

export const formatScimListResponse = <T>(
  resources: T[],
  totalResults: number,
  startIndex: number
) => ({
  schemas: [SCIM_SCHEMAS.LIST_RESPONSE],
  totalResults,
  startIndex,
  itemsPerPage: resources.length,
  Resources: resources
});

export const formatScimError = (statusCode: number, detail: string, scimType?: string) => ({
  schemas: [SCIM_SCHEMAS.ERROR],
  status: String(statusCode),
  ...(scimType ? { scimType } : {}),
  detail
});

export type TScimPrerequisiteState = {
  hasVerifiedEmailDomain: boolean;
  hasActiveSaml: boolean;
  hasActiveOidc: boolean;
};

export const describeMissingScimPrerequisites = (state: TScimPrerequisiteState): string[] => {
  const missing: string[] = [];
  if (!state.hasVerifiedEmailDomain) {
    missing.push("a verified email domain for the organization");
  }
  if (!state.hasActiveSaml && !state.hasActiveOidc) {
    missing.push("an active SAML or OIDC configuration (LDAP and OAuth 2.0 alone do not qualify)");
  }
  return missing;
};

export type TScimEmailChangeInput = {
  currentEmail: string;
  newEmail: string;
  authEnforced: boolean;
  verifiedDomains: string[];
  occupiedByOtherUser: boolean;
};

export type TScimEmailChangeDecision =
  | { outcome: "unchanged" | "allowed" }
  | { outcome: "rejected"; status: 400 | 409; scimType: "mutability" | "uniqueness"; detail: string };

const emailDomain = (email: string) => email.split("@").pop()?.toLowerCase() ?? "";

export const evaluateScimEmailChange = (input: TScimEmailChangeInput): TScimEmailChangeDecision => {
  if (input.currentEmail.trim().toLowerCase() === input.newEmail.trim().toLowerCase()) {
    return { outcome: "unchanged" };
  }
  const reject = (status: 400 | 409, scimType: "mutability" | "uniqueness", detail: string) =>
    ({ outcome: "rejected", status, scimType, detail }) as const;

  if (!input.authEnforced) {
    return reject(400, "mutability", "Email addresses can be changed through SCIM only when the organization enforces SSO.");
  }
  const owned = new Set(input.verifiedDomains.map((domain) => domain.toLowerCase()));
  if (!owned.has(emailDomain(input.currentEmail)) || !owned.has(emailDomain(input.newEmail))) {
    return reject(
      400,
      "mutability",
      "Email addresses can be changed through SCIM only between verified domains of the organization."
    );
  }
  if (input.occupiedByOtherUser) {
    return reject(409, "uniqueness", `Another account already uses '${input.newEmail}'.`);
  }
  return { outcome: "allowed" };
};

