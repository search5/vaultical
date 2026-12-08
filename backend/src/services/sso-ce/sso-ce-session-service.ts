import { Knex } from "knex";

import { TDbClient } from "@app/db";
import { TableName, TUsers } from "@app/db/schemas";
import { AuthMethod } from "@app/lib/auth/actor-types";
import { BadRequestError, ForbiddenRequestError } from "@app/lib/errors";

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
  generateUserTokens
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
    defaultOrgRole = "member"
  }: TSsoCeProvisionInput) => {
    const normalizedEmail = email.trim().toLowerCase();
    if (!normalizedEmail || !normalizedEmail.includes("@")) {
      throw new BadRequestError({ message: "Identity provider did not return a valid email address." });
    }

    const user = await db.transaction(async (tx) => {
      let existingUser = await tx<TUsers>(TableName.Users)
        .whereRaw("LOWER(email) = ?", [normalizedEmail])
        .first();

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
        id: user.id,
        email: user.email ?? normalizedEmail,
        firstName: user.firstName ?? "",
        lastName: user.lastName ?? ""
      },
      tokens
    };
  };

  return {
    provisionAndIssueTokens
  };
};
