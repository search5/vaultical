import { describe, expect, it } from "vitest";

import {
  describeMissingScimPrerequisites,
  evaluateScimEmailChange,
  extractScimEmail,
  formatScimError,
  formatScimGroup,
  formatScimListResponse,
  formatScimUser,
  generateScimToken,
  hashScimToken,
  parseScimBoolean,
  parseScimFilter,
  parseScimMemberRemovalPath,
  slugifyGroupName
} from "./scim-ce-fns";
import { SCIM_SCHEMAS } from "./scim-ce-types";

describe("scim-ce-fns", () => {
  it("generates prefixed SCIM tokens and deterministic SHA-256 hashes", () => {
    const generated = generateScimToken();
    expect(generated.rawToken.startsWith("scim_ce_")).toBe(true);
    expect(generated.rawToken.length).toBe(72);
    expect(generated.tokenPrefix).toBe(generated.rawToken.slice(0, 14));
    expect(generated.tokenHash).toBe(hashScimToken(generated.rawToken));
  });

  it("parses SCIM eq filters case-insensitively", () => {
    expect(parseScimFilter('userName eq "Alice@Example.com"')).toEqual({
      attr: "username",
      value: "Alice@Example.com"
    });
    expect(parseScimFilter('emails.value EQ "bob@corp.io"')).toEqual({
      attr: "emails.value",
      value: "bob@corp.io"
    });
    expect(parseScimFilter('displayName eq "Platform Eng"')).toEqual({
      attr: "displayname",
      value: "Platform Eng"
    });
    expect(parseScimFilter("invalid filter")).toBeNull();
    expect(parseScimFilter("")).toBeNull();
  });

  it("parses SCIM member removal filter paths", () => {
    expect(parseScimMemberRemovalPath('members[value eq "user-uuid-1"]')).toBe("user-uuid-1");
    expect(parseScimMemberRemovalPath("members")).toBeNull();
  });

  it("extracts normalized email from userName or primary emails entry", () => {
    expect(extractScimEmail({ userName: "Alice@Corp.COM" })).toBe("alice@corp.com");
    expect(
      extractScimEmail({
        userName: "alice",
        emails: [
          { value: "alt@corp.com", primary: false },
          { value: "Primary@Corp.com", primary: true }
        ]
      })
    ).toBe("primary@corp.com");
    expect(extractScimEmail({ userName: "not-an-email" })).toBeNull();
  });

  it("slugifies group display names and parses SCIM booleans", () => {
    expect(slugifyGroupName("Platform Engineering (US)")).toBe("platform-engineering-us");
    expect(parseScimBoolean(false)).toBe(false);
    expect(parseScimBoolean("false")).toBe(false);
    expect(parseScimBoolean("TRUE")).toBe(true);
    expect(parseScimBoolean("maybe")).toBeUndefined();
  });

  it("formats RFC 7643/7644 User, Group, ListResponse, and Error payloads", () => {
    const now = new Date("2026-12-08T00:00:00.000Z");
    const user = formatScimUser(
      {
        id: "u-1",
        email: "alice@example.com",
        firstName: "Alice",
        lastName: "Kim",
        isActive: true,
        externalId: "ext-u-1",
        createdAt: now,
        updatedAt: now
      },
      "http://localhost:8088/api/v1/ce/scim/v2"
    );
    expect(user.schemas).toEqual([SCIM_SCHEMAS.USER]);
    expect(user.meta.location).toBe("http://localhost:8088/api/v1/ce/scim/v2/Users/u-1");
    expect(user.externalId).toBe("ext-u-1");

    const group = formatScimGroup(
      {
        id: "g-1",
        name: "Engineering",
        slug: "engineering",
        externalId: "ext-g-1",
        members: [{ userId: "u-1", email: "alice@example.com" }],
        createdAt: now,
        updatedAt: now
      },
      "http://localhost:8088/api/v1/ce/scim/v2"
    );
    expect(group.schemas).toEqual([SCIM_SCHEMAS.GROUP]);
    expect(group.members[0].value).toBe("u-1");

    const list = formatScimListResponse([user], 1, 1);
    expect(list.schemas).toEqual([SCIM_SCHEMAS.LIST_RESPONSE]);
    expect(list.totalResults).toBe(1);

    const err = formatScimError(409, "Already exists", "uniqueness");
    expect(err).toEqual({
      schemas: [SCIM_SCHEMAS.ERROR],
      status: "409",
      scimType: "uniqueness",
      detail: "Already exists"
    });
  });
});

describe("describeMissingScimPrerequisites", () => {
  it("is empty when a verified domain and an active SAML or OIDC login exist", () => {
    expect(
      describeMissingScimPrerequisites({ hasVerifiedEmailDomain: true, hasActiveSaml: true, hasActiveOidc: false })
    ).toEqual([]);
    expect(
      describeMissingScimPrerequisites({ hasVerifiedEmailDomain: true, hasActiveSaml: false, hasActiveOidc: true })
    ).toEqual([]);
  });

  it("names each missing prerequisite", () => {
    const missing = describeMissingScimPrerequisites({
      hasVerifiedEmailDomain: false,
      hasActiveSaml: false,
      hasActiveOidc: false
    });
    expect(missing).toHaveLength(2);
    expect(missing[0]).toContain("email domain");
    expect(missing[1]).toContain("SAML or OIDC");
  });
});

describe("evaluateScimEmailChange", () => {
  const base = {
    currentEmail: "old@corp.com",
    newEmail: "new@corp.com",
    authEnforced: true,
    verifiedDomains: ["corp.com"],
    occupiedByOtherUser: false
  };

  it("treats an unchanged address, ignoring case, as no change", () => {
    expect(evaluateScimEmailChange({ ...base, newEmail: "OLD@corp.com", authEnforced: false })).toEqual({
      outcome: "unchanged"
    });
  });

  it("allows a rename between owned domains when SSO is enforced", () => {
    expect(evaluateScimEmailChange(base)).toEqual({ outcome: "allowed" });
    expect(
      evaluateScimEmailChange({
        ...base,
        newEmail: "new@other.com",
        verifiedDomains: ["corp.com", "other.com"]
      })
    ).toEqual({ outcome: "allowed" });
  });

  it("rejects the change when SSO is not enforced", () => {
    expect(evaluateScimEmailChange({ ...base, authEnforced: false })).toMatchObject({
      outcome: "rejected",
      status: 400,
      scimType: "mutability"
    });
  });

  it("rejects a move out of or into a domain the organization does not own", () => {
    expect(evaluateScimEmailChange({ ...base, newEmail: "new@evil.com" })).toMatchObject({
      outcome: "rejected",
      status: 400
    });
    expect(evaluateScimEmailChange({ ...base, currentEmail: "old@free.com" })).toMatchObject({
      outcome: "rejected",
      status: 400
    });
  });

  it("returns 409 uniqueness when another account holds the new address", () => {
    expect(evaluateScimEmailChange({ ...base, occupiedByOtherUser: true })).toMatchObject({
      outcome: "rejected",
      status: 409,
      scimType: "uniqueness"
    });
  });
});

