import crypto from "node:crypto";

import { BadRequestError } from "@app/lib/errors";

import { TCeLdapConfigUpsertInput, TLdapSearchEntry } from "./ldap-sso-ce-types";

export const DEFAULT_USER_SEARCH_FILTER = "(uid={{username}})";
export const DEFAULT_GROUP_SEARCH_FILTER = "(|(member={{dn}})(memberUid={{username}}))";

export const escapeLdapFilterValue = (value: string): string => {
  let escaped = "";
  for (let i = 0; i < value.length; i += 1) {
    const ch = value[i];
    switch (ch) {
      case "\\":
        escaped += "\\5c";
        break;
      case "*":
        escaped += "\\2a";
        break;
      case "(":
        escaped += "\\28";
        break;
      case ")":
        escaped += "\\29";
        break;
      case "\0":
        escaped += "\\00";
        break;
      default:
        escaped += ch;
        break;
    }
  }
  return escaped;
};

export const buildUserSearchFilter = (template: string, username: string): string => {
  const trimmed = template.trim() || DEFAULT_USER_SEARCH_FILTER;
  if (!trimmed.includes("{{username}}")) {
    throw new BadRequestError({
      message: "LDAP searchFilter must contain the {{username}} placeholder."
    });
  }
  const escaped = escapeLdapFilterValue(username);
  return trimmed.split("{{username}}").join(escaped);
};

export const buildGroupSearchFilter = (template: string, dn: string, username: string): string => {
  const trimmed = template.trim() || DEFAULT_GROUP_SEARCH_FILTER;
  const escapedDn = escapeLdapFilterValue(dn);
  const escapedUsername = escapeLdapFilterValue(username);
  return trimmed
    .split("{{dn}}")
    .join(escapedDn)
    .split("{{username}}")
    .join(escapedUsername);
};

export const validateLdapUrl = (url: string): string => {
  const trimmed = url.trim();
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new BadRequestError({ message: "LDAP URL must be a valid ldap:// or ldaps:// URL." });
  }
  if (parsed.protocol !== "ldap:" && parsed.protocol !== "ldaps:") {
    throw new BadRequestError({ message: "LDAP URL must use the ldap:// or ldaps:// scheme." });
  }
  if (!parsed.hostname) {
    throw new BadRequestError({ message: "LDAP URL must include a valid hostname." });
  }
  return trimmed;
};

export const validateCaCertPem = (caCert: string | null | undefined): string | null => {
  if (!caCert || !caCert.trim()) return null;
  const trimmed = caCert.trim();
  if (!trimmed.includes("-----BEGIN CERTIFICATE-----") || !trimmed.includes("-----END CERTIFICATE-----")) {
    throw new BadRequestError({
      message: "CA certificate must be a valid PEM-encoded X.509 certificate."
    });
  }
  try {
    // Verify the certificate parses as valid X.509
    // eslint-disable-next-line no-new
    new crypto.X509Certificate(trimmed);
  } catch {
    throw new BadRequestError({
      message: "CA certificate could not be parsed as a valid X.509 certificate."
    });
  }
  return trimmed;
};

export const normalizeAllowedEmailDomains = (domains?: string[] | null): string[] => {
  if (!Array.isArray(domains)) return [];
  const seen = new Set<string>();
  const normalized: string[] = [];
  for (const raw of domains) {
    const cleaned = raw.trim().toLowerCase().replace(/^@+/, "");
    if (cleaned && !seen.has(cleaned)) {
      seen.add(cleaned);
      normalized.push(cleaned);
    }
  }
  return normalized;
};

export const isEmailDomainAllowed = (email: string, allowedDomains: string[]): boolean => {
  if (!allowedDomains.length) return true;
  const atIndex = email.lastIndexOf("@");
  if (atIndex === -1) return false;
  const domain = email.slice(atIndex + 1).trim().toLowerCase();
  return allowedDomains.some((allowed) => allowed.trim().toLowerCase() === domain);
};

export const extractLdapAttribute = (entry: TLdapSearchEntry, attrName: string): string | undefined => {
  const target = attrName.trim().toLowerCase();
  if (!target) return undefined;
  for (const [key, val] of Object.entries(entry.attributes)) {
    if (key.toLowerCase() === target) {
      if (Array.isArray(val)) {
        const first = val.find((item) => typeof item === "string" && item.trim().length > 0);
        return first?.trim();
      }
      if (typeof val === "string" && val.trim().length > 0) {
        return val.trim();
      }
    }
  }
  return undefined;
};

export const validateLdapConfigInput = (input: TCeLdapConfigUpsertInput) => {
  const url = validateLdapUrl(input.url);
  const bindDN = input.bindDN.trim();
  if (!bindDN) {
    throw new BadRequestError({ message: "Bind DN is required." });
  }
  const searchBase = input.searchBase.trim();
  if (!searchBase) {
    throw new BadRequestError({ message: "Search Base is required." });
  }
  const searchFilter = (input.searchFilter ?? DEFAULT_USER_SEARCH_FILTER).trim();
  if (!searchFilter.includes("{{username}}")) {
    throw new BadRequestError({
      message: "Search Filter must contain the {{username}} placeholder."
    });
  }
  const groupSearchFilter = (input.groupSearchFilter ?? DEFAULT_GROUP_SEARCH_FILTER).trim();
  if (!groupSearchFilter) {
    throw new BadRequestError({ message: "Group Search Filter cannot be empty." });
  }
  const caCert = validateCaCertPem(input.caCert);
  const allowedEmailDomains = normalizeAllowedEmailDomains(input.allowedEmailDomains);

  return {
    isActive: Boolean(input.isActive),
    url,
    bindDN,
    searchBase,
    searchFilter,
    uniqueUserAttribute: (input.uniqueUserAttribute ?? "uid").trim() || "uid",
    emailAttribute: (input.emailAttribute ?? "mail").trim() || "mail",
    firstNameAttribute: (input.firstNameAttribute ?? "givenName").trim() || "givenName",
    lastNameAttribute: (input.lastNameAttribute ?? "sn").trim() || "sn",
    groupSearchBase: input.groupSearchBase?.trim() ? input.groupSearchBase.trim() : null,
    groupSearchFilter,
    groupNameAttribute: (input.groupNameAttribute ?? "cn").trim() || "cn",
    caCert,
    tlsRejectUnauthorized: input.tlsRejectUnauthorized ?? true,
    allowedEmailDomains,
    autoProvisionUsers: input.autoProvisionUsers ?? true,
    manageGroupMemberships: input.manageGroupMemberships ?? false
  };
};
