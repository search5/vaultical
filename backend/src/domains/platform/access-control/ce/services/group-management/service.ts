import { AccessScope } from "@app/db/schemas";
import { Actor } from "@app/domains/lib/actor-context";
import { EntityNotFoundError, RuleViolationError } from "@app/domains/lib/errors";
import { TTransactionRunner } from "@app/domains/lib/transactions";

import { Membership } from "../../models/membership";
import { TAccessControlStores, TGroupManagementService, TGroupRoleInput, TGroupStore } from "../dependencies";

const NAME_OR_SLUG_TAKEN =
  "This name or slug is already in use by another group in your organization. Please choose a different one.";

const roleInputs = ({ slug }: TGroupRoleInput) => [{ role: slug, isTemporary: false as const }];

const customRoleIdsOf = ({ slug, customRoleId }: TGroupRoleInput) =>
  new Map(customRoleId ? [[slug, customRoleId]] : []);

const orgScope = (orgId: string) => ({ scope: AccessScope.Organization as const, orgId });

// Writes a group and its org membership in one transaction. Authorization belongs to the caller.
export class GroupManagementService implements TGroupManagementService {
  constructor(
    private readonly groupStore: TGroupStore,
    private readonly transactionRunner: TTransactionRunner<TAccessControlStores>
  ) {}

  createGroup({ orgId, name, slug, role }: { orgId: string; name: string; slug: string; role: TGroupRoleInput }) {
    return this.transactionRunner.run(async ({ stores }) => {
      if (await stores.groupStore.isNameOrSlugTaken({ orgId, name, slug })) {
        throw new RuleViolationError({ message: NAME_OR_SLUG_TAKEN });
      }
      const group = await stores.groupStore.insert({ orgId, name, slug });
      await stores.membershipStore.insert(
        Membership.create({
          scope: orgScope(orgId),
          actor: Actor.group(group.id),
          roles: roleInputs(role),
          customRoleIds: customRoleIdsOf(role)
        })
      );
      return group;
    });
  }

  updateGroup({
    orgId,
    groupId,
    rename,
    role
  }: {
    orgId: string;
    groupId: string;
    rename?: { name?: string; slug?: string };
    role?: TGroupRoleInput;
  }) {
    return this.transactionRunner.run(async ({ stores }) => {
      const current = await stores.groupStore.findOwnedForUpdate({ orgId, groupId });
      if (!current) throw new EntityNotFoundError({ message: `Failed to find group with ID ${groupId}` });

      let next = current;
      if (rename && (rename.name !== undefined || rename.slug !== undefined)) {
        const taken = await stores.groupStore.isNameOrSlugTaken({
          orgId,
          name: rename.name ?? current.name,
          slug: rename.slug ?? current.slug,
          exceptGroupId: groupId
        });
        if (taken) throw new RuleViolationError({ message: NAME_OR_SLUG_TAKEN });
        next = await stores.groupStore.update(groupId, {
          ...(rename.name !== undefined && { name: rename.name }),
          ...(rename.slug !== undefined && { slug: rename.slug })
        });
      }

      if (role) {
        const [membership] = await stores.membershipStore.findByActors(orgScope(orgId), [Actor.group(groupId)]);
        if (!membership) throw new EntityNotFoundError({ message: "Group membership not found" });
        membership.changeRoles(roleInputs(role), customRoleIdsOf(role));
        await stores.membershipStore.save(membership);
      }
      return next;
    });
  }

  findOrgGroup(input: { orgId: string; groupId: string }) {
    return this.groupStore.findOrgGroup(input);
  }

  listOrgGroups(orgId: string) {
    return this.groupStore.listOrgGroups(orgId);
  }
}
