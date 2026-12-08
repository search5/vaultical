import { describe, expect, it } from "vitest";

import {
  buildGroupSearchFilter,
  buildUserSearchFilter,
  escapeLdapFilterValue,
  extractLdapAttribute,
  isEmailDomainAllowed,
  normalizeAllowedEmailDomains,
  validateCaCertPem,
  validateLdapConfigInput,
  validateLdapUrl
} from "./ldap-sso-ce-fns";

describe("ldap-sso-ce-fns", () => {
  it("escapes RFC 4515 special characters to prevent LDAP injection", () => {
    expect(escapeLdapFilterValue("alice")).toBe("alice");
    expect(escapeLdapFilterValue("admin)(|(uid=*")).toBe("admin\\29\\28|\\28uid=\\2a");
    expect(escapeLdapFilterValue("a\\b\0c")).toBe("a\\5cb\\00c");
  });

  it("builds user and group search filters with escaped placeholders", () => {
    expect(buildUserSearchFilter("(uid={{username}})", "jdoe*")).toBe("(uid=jdoe\\2a)");
    expect(
      buildGroupSearchFilter(
        "(|(member={{dn}})(memberUid={{username}}))",
        "cn=Jane (Eng),ou=users,dc=example,dc=com",
        "jane*"
      )
    ).toBe("(|(member=cn=Jane \\28Eng\\29,ou=users,dc=example,dc=com)(memberUid=jane\\2a))");
    expect(() => buildUserSearchFilter("(objectClass=person)", "jdoe")).toThrow(
      "{{username}}"
    );
  });

  it("validates LDAP URLs and rejects unsupported schemes", () => {
    expect(validateLdapUrl("ldap://ldap.example.com:389")).toBe("ldap://ldap.example.com:389");
    expect(validateLdapUrl("ldaps://ad.corp.internal:636")).toBe("ldaps://ad.corp.internal:636");
    expect(() => validateLdapUrl("https://ldap.example.com")).toThrow("ldap:// or ldaps://");
    expect(() => validateLdapUrl("not-a-url")).toThrow();
  });

  it("rejects malformed PEM CA certificates", () => {
    expect(validateCaCertPem(null)).toBeNull();
    expect(validateCaCertPem("   ")).toBeNull();
    expect(() => validateCaCertPem("not a pem")).toThrow("PEM-encoded");
    expect(() =>
      validateCaCertPem("-----BEGIN CERTIFICATE-----\nINVALID\n-----END CERTIFICATE-----")
    ).toThrow("X.509");
  });

  it("normalizes and checks allowed email domains", () => {
    const domains = normalizeAllowedEmailDomains([" @Example.COM ", "corp.io", "example.com", ""]);
    expect(domains).toEqual(["example.com", "corp.io"]);
    expect(isEmailDomainAllowed("alice@EXAMPLE.com", domains)).toBe(true);
    expect(isEmailDomainAllowed("alice@other.org", domains)).toBe(false);
    expect(isEmailDomainAllowed("anyone@anywhere.dev", [])).toBe(true);
  });

  it("extracts LDAP attributes case-insensitively", () => {
    const entry = {
      dn: "uid=alice,ou=users,dc=example,dc=com",
      attributes: {
        Mail: ["alice@example.com", "alias@example.com"],
        givenName: "Alice"
      }
    };
    expect(extractLdapAttribute(entry, "mail")).toBe("alice@example.com");
    expect(extractLdapAttribute(entry, "givenname")).toBe("Alice");
    expect(extractLdapAttribute(entry, "sn")).toBeUndefined();
  });

  it("validates full LDAP config input", () => {
    const parsed = validateLdapConfigInput({
      isActive: true,
      url: "ldap://127.0.0.1:1389",
      bindDN: "cn=admin,dc=example,dc=com",
      searchBase: "ou=users,dc=example,dc=com",
      allowedEmailDomains: ["Example.com"]
    });
    expect(parsed.searchFilter).toBe("(uid={{username}})");
    expect(parsed.allowedEmailDomains).toEqual(["example.com"]);
    expect(parsed.autoProvisionUsers).toBe(true);
    expect(parsed.tlsRejectUnauthorized).toBe(true);
  });
});
