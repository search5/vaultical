import { AccessScope, OrgMembershipRole, TableName } from "@app/db/schemas";
import { setupIntegration } from "@app/domains/lib/testing/integration";

import { accessControlServices } from "../../testing/access-control-services";

describe("GroupManagementService on Postgres", () => {
  const h = setupIntegration();

  test("should create a group with its org membership and read it back", async () => {
    const org = await h.factories.organization();
    const service = accessControlServices(h.db).groupManagementService;

    const group = await service.createGroup({
      orgId: org.id,
      name: "Platform",
      slug: "platform",
      role: { slug: OrgMembershipRole.Member, customRoleId: null }
    });

    const found = await service.findOrgGroup({ orgId: org.id, groupId: group.id });
    expect(found?.group).toMatchObject({ id: group.id, name: "Platform", slug: "platform", orgId: org.id });
    expect(found?.roles.map((r) => r.role)).toEqual([OrgMembershipRole.Member]);
    const membership = await h.db(TableName.Membership).where({ id: found?.membershipId }).first();
    expect(membership).toMatchObject({ scope: AccessScope.Organization, scopeOrgId: org.id, actorGroupId: group.id });
  });

  test("should refuse a name or slug another group of the org uses, but allow it in another org", async () => {
    const [orgA, orgB] = [await h.factories.organization(), await h.factories.organization()];
    const service = accessControlServices(h.db).groupManagementService;
    const role = { slug: OrgMembershipRole.Member, customRoleId: null };
    await service.createGroup({ orgId: orgA.id, name: "Ops", slug: "ops", role });

    await expect(service.createGroup({ orgId: orgA.id, name: "Ops", slug: "other", role })).rejects.toThrow(
      /already in use/
    );
    await expect(service.createGroup({ orgId: orgA.id, name: "Other", slug: "ops", role })).rejects.toThrow(
      /already in use/
    );
    await expect(service.createGroup({ orgId: orgB.id, name: "Ops", slug: "ops", role })).resolves.toMatchObject({
      slug: "ops"
    });
  });

  test("should rename and change the role in one call, and keep the group when the rename clashes", async () => {
    const org = await h.factories.organization();
    const service = accessControlServices(h.db).groupManagementService;
    const member = { slug: OrgMembershipRole.Member, customRoleId: null };
    const a = await service.createGroup({ orgId: org.id, name: "A", slug: "a", role: member });
    await service.createGroup({ orgId: org.id, name: "B", slug: "b", role: member });

    const updated = await service.updateGroup({
      orgId: org.id,
      groupId: a.id,
      rename: { name: "A2" },
      role: { slug: OrgMembershipRole.Admin, customRoleId: null }
    });
    expect(updated).toMatchObject({ name: "A2", slug: "a" });
    expect((await service.findOrgGroup({ orgId: org.id, groupId: a.id }))?.roles.map((r) => r.role)).toEqual([
      OrgMembershipRole.Admin
    ]);

    await expect(
      service.updateGroup({ orgId: org.id, groupId: a.id, rename: { slug: "b" }, role: member })
    ).rejects.toThrow(/already in use/);
    expect((await service.findOrgGroup({ orgId: org.id, groupId: a.id }))?.roles.map((r) => r.role)).toEqual([
      OrgMembershipRole.Admin
    ]);
  });

  test("should not find or update a group of another org", async () => {
    const [orgA, orgB] = [await h.factories.organization(), await h.factories.organization()];
    const service = accessControlServices(h.db).groupManagementService;
    const group = await service.createGroup({
      orgId: orgA.id,
      name: "A",
      slug: "a",
      role: { slug: OrgMembershipRole.Member, customRoleId: null }
    });

    expect(await service.findOrgGroup({ orgId: orgB.id, groupId: group.id })).toBeNull();
    await expect(service.updateGroup({ orgId: orgB.id, groupId: group.id, rename: { name: "x" } })).rejects.toThrow(
      /Failed to find group/
    );
  });

  test("should list one entry per role of each group of the org", async () => {
    const org = await h.factories.organization();
    const service = accessControlServices(h.db).groupManagementService;
    await service.createGroup({
      orgId: org.id,
      name: "A",
      slug: "a",
      role: { slug: OrgMembershipRole.Member, customRoleId: null }
    });
    await service.createGroup({
      orgId: org.id,
      name: "B",
      slug: "b",
      role: { slug: OrgMembershipRole.Admin, customRoleId: null }
    });

    const listed = await service.listOrgGroups(org.id);
    expect(listed.map((g) => [g.slug, g.role])).toEqual([
      ["a", OrgMembershipRole.Member],
      ["b", OrgMembershipRole.Admin]
    ]);
  });
});
