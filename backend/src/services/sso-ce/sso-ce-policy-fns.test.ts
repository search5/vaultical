import { describe, expect, it } from "vitest";

import {
  buildScimInvalidFilterError,
  normalizeEnforceSsoFlag,
  parseSamlIdpMetadataXml
} from "./sso-ce-policy-fns";

describe("sso-ce-policy-fns (Stages 3-6 TDD)", () => {
  it("prevents org lockout when enforceSso is enabled on incomplete or inactive config", () => {
    expect(() =>
      normalizeEnforceSsoFlag({
        enforceSso: true,
        isActive: true,
        isConfigComplete: false,
        providerLabel: "OIDC"
      })
    ).toThrow(/complete/i);

    expect(
      normalizeEnforceSsoFlag({
        enforceSso: true,
        isActive: false,
        isConfigComplete: true,
        providerLabel: "SAML"
      })
    ).toBe(false);

    expect(
      normalizeEnforceSsoFlag({
        enforceSso: true,
        isActive: true,
        isConfigComplete: true,
        providerLabel: "LDAP"
      })
    ).toBe(true);
  });

  it("parses entryPoint, idpIssuer, and X.509 certificate from SAML IdP Metadata XML", () => {
    const xml = `<EntityDescriptor entityID="https://idp.example.com/realm">
      <IDPSSODescriptor>
        <KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>MIICertData123</ds:X509Certificate></ds:X509Data></ds:KeyInfo></KeyDescriptor>
        <SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.example.com/saml/sso" />
      </IDPSSODescriptor>
    </EntityDescriptor>`;
    const parsed = parseSamlIdpMetadataXml(xml);
    expect(parsed.idpIssuer).toBe("https://idp.example.com/realm");
    expect(parsed.entryPoint).toBe("https://idp.example.com/saml/sso");
    expect(parsed.idpCert).toContain("BEGIN CERTIFICATE");
    expect(parsed.idpCert).toContain("MIICertData123");
  });

  it("builds RFC 7644 invalidFilter error payload", () => {
    const err = buildScimInvalidFilterError('userName co "alice"');
    expect(err.status).toBe("400");
    expect(err.scimType).toBe("invalidFilter");
    expect(err.schemas).toContain("urn:ietf:params:scim:api:messages:2.0:Error");
  });
});
