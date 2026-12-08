import crypto from "node:crypto";

import { BadRequestError } from "@app/lib/errors";

export type TCeOAuth2ProtocolMode = "oidc" | "oauth2";
export type TCeOAuth2ConfigurationType = "discovery" | "custom";

export type TCeOAuth2ConfigValidationInput = {
  protocolMode: TCeOAuth2ProtocolMode;
  configurationType: TCeOAuth2ConfigurationType;
  discoveryUrl?: string | null;
  issuer?: string | null;
  authorizationEndpoint?: string | null;
  tokenEndpoint?: string | null;
  userinfoEndpoint?: string | null;
  jwksUri?: string | null;
  clientId: string;
  scopes?: string;
  allowedEmailDomains?: string | null;
};

export const generatePkcePair = () => {
  const codeVerifier = crypto.randomBytes(32).toString("base64url");
  const codeChallenge = crypto.createHash("sha256").update(codeVerifier).digest("base64url");
  return { codeVerifier, codeChallenge };
};

export const generateRandomToken = (bytes = 32) => crypto.randomBytes(bytes).toString("hex");

export const validateEndpointUrl = (rawUrl: string, fieldName: string, allowInsecure: boolean): string => {
  const trimmed = rawUrl.trim();
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new BadRequestError({ message: `${fieldName} must be a valid URL.` });
  }

  if (parsed.protocol === "https:") {
    return trimmed;
  }

  if (allowInsecure && parsed.protocol === "http:") {
    return trimmed;
  }

  throw new BadRequestError({
    message: `${fieldName} must use https:// (got '${parsed.protocol}').`
  });
};

export const parseAllowedDomains = (raw?: string | null): string[] => {
  if (!raw) return [];
  return raw
    .split(",")
    .map((d) => d.trim().toLowerCase().replace(/^@/, ""))
    .filter(Boolean);
};

export const isEmailDomainAllowed = (email: string, allowedDomainsRaw?: string | null): boolean => {
  const allowed = parseAllowedDomains(allowedDomainsRaw);
  if (allowed.length === 0) return true;
  const domain = email.trim().toLowerCase().split("@")[1];
  if (!domain) return false;
  return allowed.includes(domain);
};

export const validateOAuth2ConfigInput = (
  input: TCeOAuth2ConfigValidationInput,
  allowInsecure: boolean
) => {
  if (!input.clientId.trim()) {
    throw new BadRequestError({ message: "Client ID is required." });
  }

  if (input.protocolMode === "oidc" && input.configurationType === "discovery") {
    if (!input.discoveryUrl?.trim()) {
      throw new BadRequestError({ message: "Discovery URL is required for OIDC discovery mode." });
    }
    validateEndpointUrl(input.discoveryUrl, "discoveryUrl", allowInsecure);
  } else if (input.protocolMode === "oidc" && input.configurationType === "custom") {
    if (!input.issuer?.trim()) {
      throw new BadRequestError({ message: "Issuer is required for custom OIDC mode." });
    }
    if (!input.authorizationEndpoint?.trim()) {
      throw new BadRequestError({ message: "Authorization endpoint is required." });
    }
    if (!input.tokenEndpoint?.trim()) {
      throw new BadRequestError({ message: "Token endpoint is required." });
    }
    if (!input.jwksUri?.trim()) {
      throw new BadRequestError({ message: "JWKS URI is required for custom OIDC mode." });
    }
    validateEndpointUrl(input.authorizationEndpoint, "authorizationEndpoint", allowInsecure);
    validateEndpointUrl(input.tokenEndpoint, "tokenEndpoint", allowInsecure);
    validateEndpointUrl(input.jwksUri, "jwksUri", allowInsecure);
    if (input.userinfoEndpoint?.trim()) {
      validateEndpointUrl(input.userinfoEndpoint, "userinfoEndpoint", allowInsecure);
    }
  } else {
    if (!input.authorizationEndpoint?.trim()) {
      throw new BadRequestError({ message: "Authorization endpoint is required for OAuth 2.0 mode." });
    }
    if (!input.tokenEndpoint?.trim()) {
      throw new BadRequestError({ message: "Token endpoint is required for OAuth 2.0 mode." });
    }
    if (!input.userinfoEndpoint?.trim()) {
      throw new BadRequestError({ message: "UserInfo endpoint is required for OAuth 2.0 mode." });
    }
    validateEndpointUrl(input.authorizationEndpoint, "authorizationEndpoint", allowInsecure);
    validateEndpointUrl(input.tokenEndpoint, "tokenEndpoint", allowInsecure);
    validateEndpointUrl(input.userinfoEndpoint, "userinfoEndpoint", allowInsecure);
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

export const buildAuthorizationUrl = ({
  authorizationEndpoint,
  clientId,
  redirectUri,
  scopes,
  state,
  nonce,
  codeChallenge
}: {
  authorizationEndpoint: string;
  clientId: string;
  redirectUri: string;
  scopes: string;
  state: string;
  nonce?: string;
  codeChallenge?: string;
}): string => {
  const url = new URL(authorizationEndpoint);
  url.searchParams.set("response_type", "code");
  url.searchParams.set("client_id", clientId);
  url.searchParams.set("redirect_uri", redirectUri);
  url.searchParams.set("scope", scopes);
  url.searchParams.set("state", state);
  if (nonce) {
    url.searchParams.set("nonce", nonce);
  }
  if (codeChallenge) {
    url.searchParams.set("code_challenge", codeChallenge);
    url.searchParams.set("code_challenge_method", "S256");
  }
  return url.toString();
};

export const extractClaimValue = (claims: Record<string, unknown>, path: string): unknown => {
  if (path in claims) return claims[path];
  const segments = path.split(".").filter(Boolean);
  let current: unknown = claims;
  for (const segment of segments) {
    if (typeof current !== "object" || current === null || !(segment in current)) {
      return undefined;
    }
    current = (current as Record<string, unknown>)[segment];
  }
  return current;
};

export const extractGroupsClaim = (claims: Record<string, unknown>, claimName: string): string[] => {
  const raw = extractClaimValue(claims, claimName);
  if (Array.isArray(raw)) {
    return raw.map((item) => (typeof item === "string" ? item.trim() : "")).filter(Boolean);
  }
  if (typeof raw === "string") {
    return raw
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
  }
  return [];
};
