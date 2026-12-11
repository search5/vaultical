import { randomUUID } from "node:crypto";

import { AccessScope, TGroups } from "@app/db/schemas";

import { TGroupStore, TOrgGroup } from "../services/dependencies";
import { InMemoryGrantStore } from "./in-memory-grant-store";

export class InMemoryGroupStore implements TGroupStore {
  constructor(private readonly grantStore: InMemoryGrantStore) {}

  async findOwnedForUpdate({ orgId, groupId }: { orgId: string; groupId: string }) {
    const group = this.grantStore.rows.groups.get(groupId);
    return group && group.orgId === orgId ? { ...group } : null;
  }

  async isNameOrSlugTaken({
    orgId,
    name,
    slug,
    exceptGroupId
  }: {
    orgId: string;
    name: string;
    slug: string;
    exceptGroupId?: string;
  }) {
    return [...this.grantStore.rows.groups.values()].some(
      (other) => other.id !== exceptGroupId && other.orgId === orgId && (other.name === name || other.slug === slug)
    );
  }

  async insert({ orgId, name, slug }: { orgId: string; name: string; slug: string }) {
    const now = new Date();
    const group: TGroups = { id: randomUUID(), orgId, name, slug, createdAt: now, updatedAt: now };
    this.grantStore.rows.groups.set(group.id, group);
    return { ...group };
  }

  async update(groupId: string, patch: { name?: string; slug?: string }) {
    const next = { ...this.grantStore.rows.groups.get(groupId)!, ...patch, updatedAt: new Date() };
    this.grantStore.rows.groups.set(groupId, next);
    return { ...next };
  }

  async findOrgGroup({ orgId, groupId }: { orgId: string; groupId: string }): Promise<TOrgGroup | null> {
    const group = this.grantStore.rows.groups.get(groupId);
    const membership = [...this.grantStore.rows.memberships.values()].find(
      (row) => row.scope === AccessScope.Organization && row.scopeOrgId === orgId && row.actorGroupId === groupId
    );
    if (!group || !membership) return null;
    const roles = [...this.grantStore.rows.membershipRoles.values()].filter(
      (row) => row.membershipId === membership.id
    );
    if (!roles.length) return null;
    return {
      group: { ...group },
      membershipId: membership.id,
      roles: roles.map((row) => {
        const customRole = row.customRoleId ? this.grantStore.rows.roles.get(row.customRoleId) : undefined;
        return {
          id: row.id,
          role: row.role,
          customRoleId: row.customRoleId ?? null,
          customRoleSlug: customRole?.slug ?? null,
          customRoleName: customRole?.name ?? null,
          isTemporary: Boolean(row.isTemporary),
          temporaryAccessEndTime: row.temporaryAccessEndTime ?? null
        };
      })
    };
  }

  async listOrgGroups(orgId: string) {
    return [...this.grantStore.rows.memberships.values()]
      .filter((row) => row.scope === AccessScope.Organization && row.scopeOrgId === orgId && row.actorGroupId)
      .flatMap((membership) => {
        const group = this.grantStore.rows.groups.get(membership.actorGroupId as string)!;
        return [...this.grantStore.rows.membershipRoles.values()]
          .filter((row) => row.membershipId === membership.id)
          .map((row) => ({ ...group, role: row.role, roleId: row.customRoleId ?? null }));
      });
  }
}
