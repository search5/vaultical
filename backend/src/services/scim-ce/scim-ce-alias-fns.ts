import { TableName } from "@app/db/schemas";
import { ORG_SCOPED_USER_ALIAS_TYPES } from "@app/services/user-alias/user-alias-fns";
import { UserAliasType } from "@app/services/user-alias/user-alias-types";

export const SCIM_USER_ALIAS_TYPE = UserAliasType.SAML;

export const SCIM_ORG_ALIAS_TYPE_VALUES: string[] = [...ORG_SCOPED_USER_ALIAS_TYPES];

// The newest SCIM alias is what the IdP last sent as the user's externalId. Older ones are kept: SSO logins
// mint their own aliases, and dropping any of them would make the user vanish from filters.
export const latestScimExternalIdSql = `(
  SELECT ua."externalId" FROM ${TableName.UserAliases} ua
  WHERE ua."userId" = ${TableName.Users}.id AND ua."orgId" = ? AND ua."aliasType" = ?
  ORDER BY ua."createdAt" DESC, ua.id DESC LIMIT 1
)`;

export const userHasAliasSql = (aliasTypeCount: number) => `EXISTS (
  SELECT 1 FROM ${TableName.UserAliases} ua
  WHERE ua."userId" = ${TableName.Users}.id AND ua."orgId" = ?
    AND ua."aliasType" IN (${Array.from({ length: aliasTypeCount }, () => "?").join(", ")})
    AND ua."externalId" = ?
)`;

export const buildAliasExistsClause = (orgId: string, externalId: string) => ({
  sql: userHasAliasSql(SCIM_ORG_ALIAS_TYPE_VALUES.length),
  bindings: [orgId, ...SCIM_ORG_ALIAS_TYPE_VALUES, externalId]
});
