import { Knex } from "knex";

import { TDbClient } from "@app/db";
import { TableName, TUserAliases, TUsers } from "@app/db/schemas";
import { TEmailDomainDALFactory } from "@app/ee/services/email-domain/email-domain-dal";
import { verifyEmailDomainOwnership } from "@app/ee/services/email-domain/email-domain-fns";
import { AuthMethod } from "@app/lib/auth/actor-types";
import { BadRequestError, ForbiddenRequestError } from "@app/lib/errors";
import { logger } from "@app/lib/logger";
import { sanitizeEmail } from "@app/lib/validator/validate-email";
import { TOrgDALFactory } from "@app/services/org/org-dal";
import { TUserDALFactory } from "@app/services/user/user-dal";
import { TUserAliasDALFactory } from "@app/services/user-alias/user-alias-dal";
import {
  adoptProvisionedShadowUser,
  resolveUsersBySsoExternalId,
  syncSsoUserProfile
} from "@app/services/user-alias/user-alias-fns";
import { UserAliasType } from "@app/services/user-alias/user-alias-types";

export type TSsoCeProvisionInput = {
  orgId: string;
  email: string;
  firstName?: string | null;
  lastName?: string | null;
  groups?: string[];
  manageGroupMemberships?: boolean;
  autoProvisionUsers?: boolean;
  authMethod: AuthMethod;
  ip: string;
  userAgent: string;
  defaultOrgRole?: string;
  // The IdP's stable identifier for the person (OIDC `sub`, SAML NameID, LDAP uid). Stored verbatim as an alias.
  externalId?: string;
};

type TGenerateUserTokensFn = (
  input: {
    userId: string;
    ip: string;
    userAgent: string;
    organizationId?: string;
    authMethod: AuthMethod;
    isMfaVerified?: boolean;
  },
  tx?: Knex
) => Promise<{ access: string; refresh: string }>;

type TSsoCeSessionServiceDeps = {
  db: TDbClient;
  generateUserTokens: TGenerateUserTokensFn;
  userDAL: Pick<TUserDALFactory, "findOne" | "updateById" | "transaction">;
  userAliasDAL: Pick<TUserAliasDALFactory, "findOne" | "create" | "updateById" | "findBySsoExternalIds">;
  orgDAL: Pick<TOrgDALFactory, "findMembership" | "find">;
  emailDomainDAL: Pick<TEmailDomainDALFactory, "findOne">;
  auditLogService: Parameters<typeof syncSsoUserProfile>[0]["auditLogService"];
};

const aliasTypeFor = (authMethod: AuthMethod): UserAliasType => {
  if (authMethod === AuthMethod.OIDC) return UserAliasType.OIDC;
  if (authMethod === AuthMethod.LDAP) return UserAliasType.LDAP;
  return UserAliasType.SAML;
};

export type TSsoCeSessionServiceFactory = ReturnType<typeof ssoCeSessionServiceFactory>;

export const splitFullName = (fullName?: string | null): { firstName: string; lastName: string } => {
  const trimmed = (fullName ?? "").trim();
  if (!trimmed) return { firstName: "", lastName: "" };
  const parts = trimmed.split(/\s+/);
  const firstName = parts[0] ?? "";
  const lastName = parts.slice(1).join(" ");
  return { firstName, lastName };
};

export const ssoCeSessionServiceFactory = ({
  db,
  generateUserTokens,
  userDAL,
  userAliasDAL,
  orgDAL,
  emailDomainDAL,
  auditLogService
}: TSsoCeSessionServiceDeps) => {
  const provisionAndIssueTokens = async ({
    orgId,
    email,
    firstName,
    lastName,
    groups,
    manageGroupMemberships = false,
    autoProvisionUsers = true,
    authMethod,
    ip,
    userAgent,
    defaultOrgRole = "member",
    externalId
  }: TSsoCeProvisionInput) => {
    const normalizedEmail = email.trim().toLowerCase();
    if (!normalizedEmail || !normalizedEmail.includes("@")) {
      throw new BadRequestError({ message: "Identity provider did not return a valid email address." });
    }

    const aliasType = aliasTypeFor(authMethod);
    const identifier = externalId?.trim() || undefined;
    let sessionAlias: TUserAliases | null = null;
    let isIdpAuthoritative = false;

    const user = await db.transaction(async (tx) => {
      let existingUser = await tx<TUsers>(TableName.Users)
        .whereRaw("LOWER(email) = ?", [normalizedEmail])
        .first();

      const orgPolicyRow = await tx(TableName.Organization)
        .where({ id: orgId })
        .first<{ authEnforced?: boolean | null; rootOrgId?: string | null }>("authEnforced", "rootOrgId");

      if (!existingUser && identifier) {
        const { resolved, ambiguousIdentifiers } = await resolveUsersBySsoExternalId({
          identifiers: [identifier],
          orgId,
          rootOrgId: orgPolicyRow?.rootOrgId,
          userAliasDAL,
          userDAL: userDAL as never,
          tx
        });
        if (ambiguousIdentifiers.length > 0) {
          throw new ForbiddenRequestError({
            message: "More than one account matches this identity provider identifier. Contact your administrator."
          });
        }
        existingUser = resolved.get(identifier);
      }

      if (!existingUser && identifier && authMethod === AuthMethod.OIDC) {
        const adopted = await adoptProvisionedShadowUser({
          externalId: identifier,
          assertedEmail: sanitizeEmail(normalizedEmail),
          orgId,
          rootOrgId: orgPolicyRow?.rootOrgId,
          userDAL,
          userAliasDAL,
          orgDAL,
          tx
        });
        if (adopted) {
          existingUser = adopted.user;
          if (adopted.adoptedFromUsername) {
            logger.info(
              { userId: adopted.user.id, orgId },
              `Adopted provisioned placeholder [userId=${adopted.user.id}] [orgId=${orgId}]`
            );
          }
        }
      }

      if (!existingUser) {
        if (!autoProvisionUsers) {
          throw new ForbiddenRequestError({
            message: "User auto-provisioning is disabled for this organization's SSO policy."
          });
        }
        const [created] = await tx<TUsers>(TableName.Users)
          .insert({
            email: normalizedEmail,
            username: normalizedEmail,
            firstName: (firstName ?? "").trim() || normalizedEmail.split("@")[0],
            lastName: (lastName ?? "").trim(),
            authMethods: [authMethod],
            isAccepted: true,
            isEmailVerified: true,
            isGhost: false
          })
          .returning("*");
        existingUser = created;
      } else {
        const currentMethods = existingUser.authMethods ?? [];
        const nextMethods = currentMethods.includes(authMethod)
          ? currentMethods
          : [...currentMethods, authMethod];
        const updates: Partial<TUsers> = {};
        if (!currentMethods.includes(authMethod)) updates.authMethods = nextMethods;
        if (!existingUser.isAccepted) updates.isAccepted = true;
        if (!existingUser.isEmailVerified) updates.isEmailVerified = true;
        if (Object.keys(updates).length > 0) {
          const [updated] = await tx<TUsers>(TableName.Users)
            .where({ id: existingUser.id })
            .update({ ...updates, updatedAt: new Date() })
            .returning("*");
          existingUser = updated;
        }
      }

      if (identifier) {
        sessionAlias =
          (await userAliasDAL.findOne({ userId: existingUser.id, orgId, aliasType, externalId: identifier }, tx)) ??
          (await userAliasDAL.create(
            {
              userId: existingUser.id,
              orgId,
              aliasType,
              externalId: identifier,
              emails: [normalizedEmail],
              isEmailVerified: true
            },
            tx
          ));
      }
      isIdpAuthoritative = Boolean(orgPolicyRow?.authEnforced);

      const existingMembership = await tx(TableName.Membership)
        .where({
          scope: "organization",
          scopeOrgId: orgId,
          actorUserId: existingUser.id
        })
        .first<{ id: string }>("id");

      if (!existingMembership) {
        if (!autoProvisionUsers) {
          throw new ForbiddenRequestError({
            message: "User auto-provisioning is disabled for this organization's SSO policy."
          });
        }
        const orgRow = await tx(TableName.Organization)
          .where({ id: orgId })
          .first<{ defaultMembershipRole?: string | null }>("defaultMembershipRole");
        const resolvedRole = orgRow?.defaultMembershipRole?.trim() || defaultOrgRole;

        const [membership] = await tx(TableName.Membership)
          .insert({
            scope: "organization",
            scopeOrgId: orgId,
            actorUserId: existingUser.id,
            status: "accepted",
            isActive: true
          })
          .returning<{ id: string }[]>(["id"]);

        await tx(TableName.MembershipRole).insert({
          membershipId: membership.id,
          role: resolvedRole,
          isTemporary: false
        });
      }

      if (manageGroupMemberships && Array.isArray(groups)) {
        const normalizedGroupSet = new Set(groups.map((g) => g.trim().toLowerCase()).filter(Boolean));
        const orgGroups = await tx(TableName.Groups)
          .where({ orgId })
          .select<{ id: string; slug: string; name: string }[]>("id", "slug", "name");

        const targetGroupIds = new Set(
          orgGroups
            .filter(
              (g) =>
                normalizedGroupSet.has(g.slug.toLowerCase()) ||
                normalizedGroupSet.has(g.name.toLowerCase())
            )
            .map((g) => g.id)
        );

        const orgGroupIds = orgGroups.map((g) => g.id);
        if (orgGroupIds.length > 0) {
          const currentLinks = await tx(TableName.UserGroupMembership)
            .where({ userId: existingUser.id })
            .whereIn("groupId", orgGroupIds)
            .select<{ id: string; groupId: string }[]>("id", "groupId");

          const currentGroupIds = new Set(currentLinks.map((l) => l.groupId));
          const toAdd = [...targetGroupIds].filter((gid) => !currentGroupIds.has(gid));
          const toRemove = currentLinks.filter((l) => !targetGroupIds.has(l.groupId)).map((l) => l.id);

          if (toRemove.length > 0) {
            await tx(TableName.UserGroupMembership).whereIn("id", toRemove).del();
          }
          if (toAdd.length > 0) {
            await tx(TableName.UserGroupMembership).insert(
              toAdd.map((groupId) => ({
                groupId,
                userId: existingUser.id,
                isPending: false
              }))
            );
          }
        }
      }

      return existingUser;
    });

    let sessionUser = user;
    if (sessionAlias) {
      try {
        const assertedEmail = sanitizeEmail(normalizedEmail);
        const ownsDomain =
          isIdpAuthoritative &&
          (await verifyEmailDomainOwnership({ email: assertedEmail, orgId, emailDomainDAL })
            .then(() => true)
            .catch(() => false));
        sessionUser = await syncSsoUserProfile({
          user,
          userAlias: sessionAlias,
          assertedEmail,
          assertedFirstName: firstName,
          assertedLastName: lastName,
          orgId,
          isIdpAuthoritative: ownsDomain,
          userDAL,
          userAliasDAL,
          emailDomainDAL,
          auditLogService
        });
      } catch (error) {
        logger.error(error, `SSO profile sync failed [userId=${user.id}] [orgId=${orgId}]`);
      }
    }

    const tokens = await generateUserTokens({
      userId: user.id,
      ip,
      userAgent,
      organizationId: orgId,
      authMethod,
      isMfaVerified: false
    });

    return {
      user: {
        id: sessionUser.id,
        email: sessionUser.email ?? normalizedEmail,
        firstName: sessionUser.firstName ?? "",
        lastName: sessionUser.lastName ?? ""
      },
      tokens
    };
  };

  return {
    provisionAndIssueTokens
  };
};
