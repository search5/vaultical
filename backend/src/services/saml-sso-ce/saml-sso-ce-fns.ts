import crypto from "node:crypto";

import { BadRequestError } from "@app/lib/errors";
import {
  isEmailDomainAllowed,
  parseAllowedDomains,
  validateEndpointUrl
} from "@app/services/oauth2-sso-ce/oauth2-sso-ce-fns";

export { isEmailDomainAllowed, parseAllowedDomains };

export type TParsedX509Cert = {
  normalizedPem: string;
  fingerprint256: string;
  notAfter: Date;
};

export const parseAndValidateIdpCert = (rawPem: string): TParsedX509Cert => {
  const trimmed = rawPem.trim();
  if (!trimmed) {
    throw new BadRequestError({ message: "IdP X.509 certificate (PEM) is required." });
  }

  let normalizedPem = trimmed;
  if (!trimmed.includes("BEGIN CERTIFICATE")) {
    const cleanBody = trimmed.replace(/\s+/g, "");
    const lines = cleanBody.match(/.{1,64}/g) ?? [];
    normalizedPem = `-----BEGIN CERTIFICATE-----\n${lines.join("\n")}\n-----END CERTIFICATE-----`;
  }

  let x509: crypto.X509Certificate;
  try {
    x509 = new crypto.X509Certificate(normalizedPem);
  } catch {
    throw new BadRequestError({
      message: "Invalid X.509 certificate. Please provide a valid PEM-encoded IdP signing certificate."
    });
  }

  const notAfter = new Date(x509.validTo);
  return {
    normalizedPem,
    fingerprint256: x509.fingerprint256,
    notAfter
  };
};

export const validateSamlConfigInput = (
  input: {
    entryPoint: string;
    issuer: string;
    allowedEmailDomains?: string | null;
  },
  allowInsecureUrls: boolean
) => {
  validateEndpointUrl(input.entryPoint, "entryPoint", allowInsecureUrls);
  if (!input.issuer.trim()) {
    throw new BadRequestError({ message: "SP Entity ID (issuer) is required." });
  }
  if (input.allowedEmailDomains) {
    const domains = parseAllowedDomains(input.allowedEmailDomains);
    for (const d of domains) {
      if (!/^[a-z0-9.-]+\.[a-z]{2,}$/.test(d)) {
        throw new BadRequestError({ message: `Invalid allowed email domain '${d}'.` });
      }
    }
  }
};

const readStringAttr = (profile: Record<string, unknown>, attrName: string): string => {
  const direct = profile[attrName];
  if (typeof direct === "string" && direct.trim()) return direct.trim();
  if (Array.isArray(direct)) {
    const first: unknown = direct.find((v) => typeof v === "string" && v.trim());
    if (typeof first === "string") return first.trim();
  }
  return "";
};

export const extractSamlProfileClaims = (
  profile: Record<string, unknown>,
  mapping: {
    emailAttribute: string;
    firstNameAttribute: string;
    lastNameAttribute: string;
    groupsAttribute: string;
  }
): {
  email: string;
  firstName: string;
  lastName: string;
  groups: string[];
  nameId: string | null;
  assertionId: string | null;
  inResponseTo: string | null;
} => {
  const emailFromAttr = readStringAttr(profile, mapping.emailAttribute);
  const nameId = typeof profile.nameID === "string" ? profile.nameID.trim() : "";
  const email = (emailFromAttr || nameId).toLowerCase();

  let firstName = readStringAttr(profile, mapping.firstNameAttribute);
  let lastName = readStringAttr(profile, mapping.lastNameAttribute);
  if (!firstName && !lastName) {
    const displayName = readStringAttr(profile, "displayName") || readStringAttr(profile, "name");
    if (displayName) {
      const parts = displayName.split(/\s+/);
      firstName = parts[0] ?? "";
      lastName = parts.slice(1).join(" ");
    }
  }

  const rawGroups = profile[mapping.groupsAttribute];
  let groups: string[] = [];
  if (Array.isArray(rawGroups)) {
    groups = rawGroups.map((g) => (typeof g === "string" ? g.trim() : "")).filter(Boolean);
  } else if (typeof rawGroups === "string" && rawGroups.trim()) {
    groups = rawGroups
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
  }

  const assertionId =
    typeof profile.sessionIndex === "string" && profile.sessionIndex.trim()
      ? profile.sessionIndex.trim()
      : null;
  const inResponseTo =
    typeof profile.inResponseTo === "string" && profile.inResponseTo.trim()
      ? profile.inResponseTo.trim()
      : null;

  return { email, firstName, lastName, groups, nameId: nameId || null, assertionId, inResponseTo };
};
