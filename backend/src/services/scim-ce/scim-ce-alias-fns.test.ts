import { describe, expect, it } from "vitest";

import {
  buildAliasExistsClause,
  latestScimExternalIdSql,
  SCIM_ORG_ALIAS_TYPE_VALUES,
  SCIM_USER_ALIAS_TYPE
} from "./scim-ce-alias-fns";

describe("scim alias sql", () => {
  it("stores SCIM externalIds as SAML aliases, an organization-scoped type", () => {
    expect(SCIM_USER_ALIAS_TYPE).toBe("saml");
    expect(SCIM_ORG_ALIAS_TYPE_VALUES).toContain("saml");
    expect(SCIM_ORG_ALIAS_TYPE_VALUES).not.toContain("google");
    expect(SCIM_ORG_ALIAS_TYPE_VALUES).not.toContain("github");
  });

  it("matches an alias per user, scoped to the organization and its alias types, case-sensitively", () => {
    const clause = buildAliasExistsClause("org-1", "Alice@Corp");
    expect(clause.sql).toContain("EXISTS");
    expect(clause.sql).toContain('"orgId" = ?');
    expect(clause.sql).toContain('ua."externalId" = ?');
    expect(clause.sql).not.toMatch(/LOWER/i);
    expect(clause.bindings).toEqual(["org-1", ...SCIM_ORG_ALIAS_TYPE_VALUES, "Alice@Corp"]);
  });

  it("picks the newest alias of the organization for the user's externalId, with a total order", () => {
    expect(latestScimExternalIdSql).toContain('ORDER BY ua."createdAt" DESC, ua.id DESC LIMIT 1');
    expect(latestScimExternalIdSql).toContain('"aliasType" = ?');
  });
});
