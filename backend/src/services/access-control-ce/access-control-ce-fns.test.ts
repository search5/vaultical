import { describe, expect, it } from "vitest";

import { BadRequestError } from "@app/lib/errors";

import {
  normalizeGroupSlug,
  validateCustomRoleInput,
  validateTemporaryPrivilegeInput
} from "./access-control-ce-fns";

describe("validateCustomRoleInput", () => {
  it("accepts a valid custom role slug and rules", () => {
    const result = validateCustomRoleInput({
      name: "Dev Secret Reader",
      slug: "dev-secret-reader",
      description: "Read-only access in dev",
      permissions: [
        { action: ["read", "describeSecret"], subject: "secrets", conditions: { environment: "dev" } },
        { action: "read", subject: "secrets", conditions: { environment: "prod" }, inverted: true }
      ]
    });

    expect(result.slug).toBe("dev-secret-reader");
    expect(result.permissions).toHaveLength(2);
  });

  it("rejects built-in role slugs", () => {
    for (const reserved of ["admin", "member", "viewer", "no-access", "custom"]) {
      expect(() =>
        validateCustomRoleInput({
          name: "Reserved",
          slug: reserved,
          permissions: [{ action: "read", subject: "secrets" }]
        })
      ).toThrow(BadRequestError);
    }
  });

  it("rejects invalid slug formats", () => {
    for (const invalid of ["", "UpperCase", "has space", "bad_underscore", "a".repeat(65)]) {
      expect(() =>
        validateCustomRoleInput({
          name: "Bad Slug",
          slug: invalid,
          permissions: [{ action: "read", subject: "secrets" }]
        })
      ).toThrow(BadRequestError);
    }
  });

  it("rejects empty permissions array or empty action/subject", () => {
    expect(() =>
      validateCustomRoleInput({
        name: "No Rules",
        slug: "no-rules",
        permissions: []
      })
    ).toThrow(BadRequestError);

    expect(() =>
      validateCustomRoleInput({
        name: "Empty Action",
        slug: "empty-action",
        permissions: [{ action: [], subject: "secrets" }]
      })
    ).toThrow(BadRequestError);

    expect(() =>
      validateCustomRoleInput({
        name: "Empty Subject",
        slug: "empty-subject",
        permissions: [{ action: "read", subject: "" }]
      })
    ).toThrow(BadRequestError);
  });

  it("allows safe {{identity.*}} templates and rejects unsafe or unescaped templates", () => {
    const valid = validateCustomRoleInput({
      name: "Identity Scoped",
      slug: "identity-scoped",
      permissions: [
        {
          action: "read",
          subject: "secrets",
          conditions: { secretPath: "/apps/{{identity.username}}" }
        }
      ]
    });
    expect(valid.slug).toBe("identity-scoped");

    expect(() =>
      validateCustomRoleInput({
        name: "Unsafe Template",
        slug: "unsafe-template",
        permissions: [
          {
            action: "read",
            subject: "secrets",
            conditions: { secretPath: "/apps/{{user.email}}" }
          }
        ]
      })
    ).toThrow(BadRequestError);

    expect(() =>
      validateCustomRoleInput({
        name: "Unescaped Template",
        slug: "unescaped-template",
        permissions: [
          {
            action: "read",
            subject: "secrets",
            conditions: { secretPath: "/apps/{{{identity.username}}}" }
          }
        ]
      })
    ).toThrow(BadRequestError);
  });
});

describe("validateTemporaryPrivilegeInput", () => {
  it("normalizes temporary fields to null when isTemporary is false", () => {
    const result = validateTemporaryPrivilegeInput({
      isTemporary: false,
      temporaryRange: "1h",
      temporaryAccessStartTime: new Date("2026-06-01T00:00:00.000Z")
    });

    expect(result).toEqual({
      isTemporary: false,
      temporaryMode: null,
      temporaryRange: null,
      temporaryAccessStartTime: null,
      temporaryAccessEndTime: null
    });
  });

  it("computes temporaryAccessEndTime for valid relative ranges", () => {
    const start = new Date("2026-06-01T00:00:00.000Z");
    const result = validateTemporaryPrivilegeInput({
      isTemporary: true,
      temporaryRange: "2h",
      temporaryAccessStartTime: start
    });

    expect(result.isTemporary).toBe(true);
    expect(result.temporaryMode).toBe("relative");
    expect(result.temporaryAccessEndTime?.toISOString()).toBe("2026-06-01T02:00:00.000Z");
  });

  it("supports minutes and days in temporaryRange", () => {
    const start = new Date("2026-06-01T00:00:00.000Z");

    expect(
      validateTemporaryPrivilegeInput({
        isTemporary: true,
        temporaryRange: "30m",
        temporaryAccessStartTime: start
      }).temporaryAccessEndTime?.toISOString()
    ).toBe("2026-06-01T00:30:00.000Z");

    expect(
      validateTemporaryPrivilegeInput({
        isTemporary: true,
        temporaryRange: "7d",
        temporaryAccessStartTime: start
      }).temporaryAccessEndTime?.toISOString()
    ).toBe("2026-06-08T00:00:00.000Z");
  });

  it("throws BadRequestError when temporary fields are missing or invalid", () => {
    expect(() =>
      validateTemporaryPrivilegeInput({
        isTemporary: true,
        temporaryRange: null,
        temporaryAccessStartTime: new Date("2026-06-01T00:00:00.000Z")
      })
    ).toThrow(BadRequestError);

    expect(() =>
      validateTemporaryPrivilegeInput({
        isTemporary: true,
        temporaryRange: "0h",
        temporaryAccessStartTime: new Date("2026-06-01T00:00:00.000Z")
      })
    ).toThrow(BadRequestError);

    expect(() =>
      validateTemporaryPrivilegeInput({
        isTemporary: true,
        temporaryRange: "invalid",
        temporaryAccessStartTime: new Date("2026-06-01T00:00:00.000Z")
      })
    ).toThrow(BadRequestError);
  });
});

describe("normalizeGroupSlug", () => {
  it("trims and accepts valid group slugs", () => {
    expect(normalizeGroupSlug("  platform-eng-1  ")).toBe("platform-eng-1");
  });

  it("rejects invalid group slugs", () => {
    expect(() => normalizeGroupSlug("Platform Eng")).toThrow(BadRequestError);
    expect(() => normalizeGroupSlug("")).toThrow(BadRequestError);
  });
});
