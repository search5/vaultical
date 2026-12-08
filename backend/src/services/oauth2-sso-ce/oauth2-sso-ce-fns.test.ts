import crypto from "node:crypto";
import { describe, expect, it } from "vitest";

import { BadRequestError } from "@app/lib/errors";

import {
  buildAuthorizationUrl,
  extractClaimValue,
  extractGroupsClaim,
  generatePkcePair,
  isEmailDomainAllowed,
  validateEndpointUrl,
  validateOAuth2ConfigInput
} from "./oauth2-sso-ce-fns";

describe("oauth2-sso-ce-fns", () => {
  describe("generatePkcePair", () => {
    it("generates a valid S256 PKCE verifier and challenge", () => {
      const { codeVerifier, codeChallenge } = generatePkcePair();
      expect(codeVerifier.length).toBeGreaterThanOrEqual(43);
      const expected = crypto.createHash("sha256").update(codeVerifier).digest("base64url");
      expect(codeChallenge).toBe(expected);
    });
  });

  describe("validateEndpointUrl", () => {
    it("accepts https URLs and rejects http when allowInsecure=false", () => {
      expect(validateEndpointUrl("https://idp.example.com/auth", "auth", false)).toBe(
        "https://idp.example.com/auth"
      );
      expect(() => validateEndpointUrl("http://idp.example.com/auth", "auth", false)).toThrow(
        BadRequestError
      );
      expect(validateEndpointUrl("http://127.0.0.1:9999/auth", "auth", true)).toBe(
        "http://127.0.0.1:9999/auth"
      );
      expect(() => validateEndpointUrl("ftp://idp.example.com/auth", "auth", true)).toThrow(BadRequestError);
    });
  });

  describe("validateOAuth2ConfigInput", () => {
    it("validates OIDC discovery, OIDC custom, and pure OAuth2 modes", () => {
      expect(() =>
        validateOAuth2ConfigInput(
          {
            protocolMode: "oidc",
            configurationType: "discovery",
            discoveryUrl: "https://idp.example.com/.well-known/openid-configuration",
            clientId: "client-1"
          },
          false
        )
      ).not.toThrow();

      expect(() =>
        validateOAuth2ConfigInput(
          {
            protocolMode: "oidc",
            configurationType: "custom",
            issuer: "https://idp.example.com",
            authorizationEndpoint: "https://idp.example.com/auth",
            tokenEndpoint: "https://idp.example.com/token",
            clientId: "client-1"
          },
          false
        )
      ).toThrow(BadRequestError);

      expect(() =>
        validateOAuth2ConfigInput(
          {
            protocolMode: "oauth2",
            configurationType: "custom",
            authorizationEndpoint: "https://idp.example.com/auth",
            tokenEndpoint: "https://idp.example.com/token",
            userinfoEndpoint: "https://idp.example.com/userinfo",
            clientId: "client-2"
          },
          false
        )
      ).not.toThrow();

      expect(() =>
        validateOAuth2ConfigInput(
          {
            protocolMode: "oauth2",
            configurationType: "custom",
            authorizationEndpoint: "https://idp.example.com/auth",
            tokenEndpoint: "https://idp.example.com/token",
            clientId: "client-2"
          },
          false
        )
      ).toThrow(BadRequestError);
    });
  });

  describe("isEmailDomainAllowed", () => {
    it("allows all domains when empty and enforces allowlist when configured", () => {
      expect(isEmailDomainAllowed("alice@any.org", null)).toBe(true);
      expect(isEmailDomainAllowed("alice@corp.io", "corp.io, partner.com")).toBe(true);
      expect(isEmailDomainAllowed("alice@evil.com", "corp.io, partner.com")).toBe(false);
    });
  });

  describe("buildAuthorizationUrl", () => {
    it("builds authorization URL with PKCE and nonce", () => {
      const url = new URL(
        buildAuthorizationUrl({
          authorizationEndpoint: "https://idp.example.com/authorize",
          clientId: "cid",
          redirectUri: "https://app.example.com/callback",
          scopes: "openid email profile",
          state: "st-1",
          nonce: "nn-1",
          codeChallenge: "cc-1"
        })
      );
      expect(url.searchParams.get("response_type")).toBe("code");
      expect(url.searchParams.get("client_id")).toBe("cid");
      expect(url.searchParams.get("state")).toBe("st-1");
      expect(url.searchParams.get("nonce")).toBe("nn-1");
      expect(url.searchParams.get("code_challenge")).toBe("cc-1");
      expect(url.searchParams.get("code_challenge_method")).toBe("S256");
    });
  });

  describe("claim extraction", () => {
    it("supports direct, nested, array, and comma-separated claims", () => {
      const claims = {
        user: { email: "bob@example.com" },
        groups: ["platform-eng", "sec-ops"],
        rolesCsv: "dev, qa"
      };
      expect(extractClaimValue(claims, "user.email")).toBe("bob@example.com");
      expect(extractGroupsClaim(claims, "groups")).toEqual(["platform-eng", "sec-ops"]);
      expect(extractGroupsClaim(claims, "rolesCsv")).toEqual(["dev", "qa"]);
    });
  });
});
