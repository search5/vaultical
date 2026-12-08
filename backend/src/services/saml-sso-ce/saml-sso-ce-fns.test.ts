import { execFileSync } from "node:child_process";
import { describe, expect, it } from "vitest";

import { BadRequestError } from "@app/lib/errors";

import {
  extractSamlProfileClaims,
  parseAndValidateIdpCert,
  validateSamlConfigInput
} from "./saml-sso-ce-fns";

const generateSelfSignedCertPem = (): string =>
  execFileSync(
    "openssl",
    [
      "req",
      "-x509",
      "-newkey",
      "rsa:2048",
      "-keyout",
      "/dev/null",
      "-days",
      "1",
      "-nodes",
      "-subj",
      "/CN=test-idp.example.com"
    ],
    { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }
  );

describe("saml-sso-ce-fns", () => {
  it("parses valid PEM X.509 certificate and rejects invalid certificates", () => {
    const pem = generateSelfSignedCertPem();
    const parsed = parseAndValidateIdpCert(pem);
    expect(parsed.fingerprint256).toMatch(/^[0-9A-F:]+$/);
    expect(parsed.notAfter.getTime()).toBeGreaterThan(Date.now());

    // Raw base64 body without PEM headers is normalized automatically
    const stripped = pem
      .replace(/-----BEGIN CERTIFICATE-----/g, "")
      .replace(/-----END CERTIFICATE-----/g, "")
      .trim();
    const parsedStripped = parseAndValidateIdpCert(stripped);
    expect(parsedStripped.fingerprint256).toBe(parsed.fingerprint256);

    expect(() => parseAndValidateIdpCert("not-a-cert")).toThrow(BadRequestError);
    expect(() => parseAndValidateIdpCert("")).toThrow(BadRequestError);
  });

  it("validates SAML config entryPoint URL and allowed email domains", () => {
    expect(() =>
      validateSamlConfigInput(
        {
          entryPoint: "https://idp.example.com/saml/sso",
          issuer: "https://app.example.com/saml/metadata",
          allowedEmailDomains: "corp.example.com, partner.io"
        },
        false
      )
    ).not.toThrow();

    expect(() =>
      validateSamlConfigInput(
        {
          entryPoint: "http://idp.example.com/saml/sso",
          issuer: "https://app.example.com/saml/metadata"
        },
        false
      )
    ).toThrow(BadRequestError);

    expect(() =>
      validateSamlConfigInput(
        {
          entryPoint: "https://idp.example.com/saml/sso",
          issuer: "https://app.example.com/saml/metadata",
          allowedEmailDomains: "bad_domain"
        },
        false
      )
    ).toThrow(BadRequestError);
  });

  it("extracts email (with NameID fallback), names, and groups from SAML profile", () => {
    const res1 = extractSamlProfileClaims(
      {
        nameID: "fallback@corp.example.com",
        email: "Alice@Corp.Example.com",
        firstName: "Alice",
        lastName: "Kim",
        groups: ["platform-eng", "sec-ops"]
      },
      {
        emailAttribute: "email",
        firstNameAttribute: "firstName",
        lastNameAttribute: "lastName",
        groupsAttribute: "groups"
      }
    );
    expect(res1.email).toBe("alice@corp.example.com");
    expect(res1.firstName).toBe("Alice");
    expect(res1.lastName).toBe("Kim");
    expect(res1.groups).toEqual(["platform-eng", "sec-ops"]);

    const res2 = extractSamlProfileClaims(
      {
        nameID: "bob@corp.example.com",
        displayName: "Bob Lee",
        groups: "dev, qa"
      },
      {
        emailAttribute: "email",
        firstNameAttribute: "firstName",
        lastNameAttribute: "lastName",
        groupsAttribute: "groups"
      }
    );
    expect(res2.email).toBe("bob@corp.example.com");
    expect(res2.firstName).toBe("Bob");
    expect(res2.lastName).toBe("Lee");
    expect(res2.groups).toEqual(["dev", "qa"]);
  });
});
