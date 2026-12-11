import { describe, expect, it, vi } from "vitest";

import { TActorContext } from "@app/domains/lib/actor-context";

import { TScimCeDALFactory } from "./scim-ce-dal";
import { hashScimToken } from "./scim-ce-fns";
import { scimCeServiceFactory } from "./scim-ce-service";
import { ScimHttpError, TCeScimTokenRow, TScimGroupRecord, TScimUserRecord } from "./scim-ce-types";

const makeActor = (orgId = "org-1"): TActorContext =>
  ({
    principal: { type: "user", id: "user-admin" },
    org: { id: orgId }
  }) as unknown as TActorContext;

const makePerm = (allowed = true) => ({
  getOrgPermission: vi.fn().mockResolvedValue({
    can: vi.fn().mockReturnValue(allowed)
  })
});

const makeBaseDal = (overrides: Partial<TScimCeDALFactory> = {}): TScimCeDALFactory =>
  ({
    listTokensByOrg: vi.fn().mockResolvedValue([]),
    findTokenByHash: vi.fn().mockResolvedValue(null),
    createToken: vi.fn(),
    findEmailChangeContext: vi
      .fn()
      .mockResolvedValue({ authEnforced: true, verifiedDomains: ["corp.com"], occupiedByOtherUser: false }),
    findScimPrerequisiteState: vi.fn().mockResolvedValue({
      hasVerifiedEmailDomain: true,
      hasActiveSaml: true,
      hasActiveOidc: false
    }),
    deleteToken: vi.fn().mockResolvedValue(true),
    touchTokenLastUsed: vi.fn().mockResolvedValue(undefined),
    createEvent: vi.fn().mockResolvedValue({}),
    listEventsByOrg: vi.fn().mockResolvedValue([]),
    listOrgUsers: vi.fn().mockResolvedValue({ users: [], totalResults: 0 }),
    findOrgUserById: vi.fn().mockResolvedValue(null),
    findOrgUserByEmail: vi.fn().mockResolvedValue(null),
    createOrLinkOrgUser: vi.fn(),
    updateOrgUser: vi.fn(),
    removeOrgUser: vi.fn().mockResolvedValue(true),
    listOrgGroups: vi.fn().mockResolvedValue({ groups: [], totalResults: 0 }),
    findOrgGroupById: vi.fn().mockResolvedValue(null),
    findOrgGroupByNameOrSlug: vi.fn().mockResolvedValue(null),
    createOrgGroup: vi.fn(),
    updateOrgGroup: vi.fn(),
    deleteOrgGroup: vi.fn().mockResolvedValue(true),
    ...overrides
  }) as unknown as TScimCeDALFactory;

const now = new Date("2026-12-08T00:00:00.000Z");

describe("scim-ce-service", () => {
  it("creates SCIM token returning plaintext once, omits hash, and enforces permissions", async () => {
    const createdRow: TCeScimTokenRow = {
      id: "tok-1",
      orgId: "org-1",
      description: "Okta SCIM",
      tokenPrefix: "scim_ce_abcdef",
      tokenHash: "hashed",
      ttlDays: 30,
      expiresAt: new Date(Date.now() + 30 * 86_400_000),
      lastUsedAt: null,
      createdByUserId: "user-admin",
      createdAt: now,
      updatedAt: now
    };
    const dal = makeBaseDal({
      createToken: vi.fn().mockResolvedValue(createdRow)
    });
    const service = scimCeServiceFactory({ scimCeDAL: dal, orgPermissionService: makePerm(true) });

    const { token, scimToken } = await service.createToken(makeActor(), {
      description: "Okta SCIM",
      ttlDays: 30
    });
    expect(scimToken.startsWith("scim_ce_")).toBe(true);
    expect("tokenHash" in token).toBe(false);
    expect(token.description).toBe("Okta SCIM");

    const deniedService = scimCeServiceFactory({
      scimCeDAL: dal,
      orgPermissionService: makePerm(false)
    });
    await expect(deniedService.listTokens(makeActor())).rejects.toThrow("do not have permission");
  });

  it("refuses to create a token until the organization meets the SCIM prerequisites", async () => {
    const createToken = vi.fn();
    const dal = makeBaseDal({
      createToken,
      findScimPrerequisiteState: vi
        .fn()
        .mockResolvedValue({ hasVerifiedEmailDomain: false, hasActiveSaml: false, hasActiveOidc: false })
    });
    const service = scimCeServiceFactory({ scimCeDAL: dal, orgPermissionService: makePerm(true) });

    await expect(service.createToken(makeActor(), { description: "Okta" })).rejects.toThrow(
      /verified email domain.*SAML or OIDC/s
    );
    expect(createToken).not.toHaveBeenCalled();
  });

  it("reports which SCIM prerequisites are still missing", async () => {
    const dal = makeBaseDal({
      findScimPrerequisiteState: vi
        .fn()
        .mockResolvedValue({ hasVerifiedEmailDomain: true, hasActiveSaml: false, hasActiveOidc: false })
    });
    const service = scimCeServiceFactory({ scimCeDAL: dal, orgPermissionService: makePerm(true) });

    const result = await service.getPrerequisites(makeActor());

    expect(result.ready).toBe(false);
    expect(result.hasVerifiedEmailDomain).toBe(true);
    expect(result.missing).toEqual([expect.stringContaining("SAML or OIDC")]);
  });

  it("only lets people who can read SCIM see the prerequisites", async () => {
    const service = scimCeServiceFactory({ scimCeDAL: makeBaseDal(), orgPermissionService: makePerm(false) });
    await expect(service.getPrerequisites(makeActor())).rejects.toThrow("do not have permission");
  });

  it("authenticates valid Bearer token and rejects expired or unknown tokens", async () => {
    const raw = "scim_ce_1234567890abcdef";
    const validRow: TCeScimTokenRow = {
      id: "tok-valid",
      orgId: "org-1",
      description: "Valid",
      tokenPrefix: raw.slice(0, 14),
      tokenHash: hashScimToken(raw),
      ttlDays: 30,
      expiresAt: new Date(Date.now() + 60_000),
      lastUsedAt: null,
      createdByUserId: null,
      createdAt: now,
      updatedAt: now
    };
    const expiredRow: TCeScimTokenRow = {
      ...validRow,
      id: "tok-exp",
      expiresAt: new Date(Date.now() - 60_000)
    };

    const dal = makeBaseDal({
      findTokenByHash: vi
        .fn()
        .mockResolvedValueOnce(validRow)
        .mockResolvedValueOnce(expiredRow)
        .mockResolvedValueOnce(null)
    });
    const service = scimCeServiceFactory({ scimCeDAL: dal, orgPermissionService: makePerm(true) });

    const auth = await service.authenticateScimToken(`Bearer ${raw}`);
    expect(auth).toEqual({ orgId: "org-1", tokenId: "tok-valid" });
    expect(dal.touchTokenLastUsed).toHaveBeenCalledWith("tok-valid");

    await expect(service.authenticateScimToken(`Bearer ${raw}`)).rejects.toThrow("expired");
    await expect(service.authenticateScimToken("Bearer unknown")).rejects.toThrow("Invalid");
    await expect(service.authenticateScimToken(undefined)).rejects.toThrow(ScimHttpError);
  });

  it("provisions SCIM users, prevents duplicates with 409, and applies PatchOp deactivation", async () => {
    const userRecord: TScimUserRecord = {
      id: "u-1",
      email: "scim.user@example.com",
      firstName: "Scim",
      lastName: "User",
      isActive: true,
      externalId: "ext-1",
      createdAt: now,
      updatedAt: now
    };
    const dal = makeBaseDal({
      findOrgUserByEmail: vi.fn().mockResolvedValueOnce(null).mockResolvedValueOnce(userRecord),
      createOrLinkOrgUser: vi.fn().mockResolvedValue(userRecord),
      updateOrgUser: vi.fn().mockResolvedValue({ ...userRecord, isActive: false })
    });
    const service = scimCeServiceFactory({ scimCeDAL: dal, orgPermissionService: makePerm(true) });

    const created = await service.createScimUser({
      orgId: "org-1",
      tokenId: "tok-1",
      baseUrl: "http://localhost:8088/api/v1/ce/scim/v2",
      payload: {
        userName: "scim.user@example.com",
        name: { givenName: "Scim", familyName: "User" },
        externalId: "ext-1"
      }
    });
    expect(created.id).toBe("u-1");
    expect(dal.createEvent).toHaveBeenCalledWith(
      expect.objectContaining({ method: "POST", resourceType: "User", statusCode: 201 })
    );

    await expect(
      service.createScimUser({
        orgId: "org-1",
        tokenId: "tok-1",
        baseUrl: "http://localhost:8088/api/v1/ce/scim/v2",
        payload: { userName: "scim.user@example.com" }
      })
    ).rejects.toMatchObject({ statusCode: 409, scimType: "uniqueness" });

    const patched = await service.patchScimUser({
      orgId: "org-1",
      tokenId: "tok-1",
      userId: "u-1",
      baseUrl: "http://localhost:8088/api/v1/ce/scim/v2",
      operations: [{ op: "replace", value: { active: false } }]
    });
    expect(patched.active).toBe(false);
    expect(dal.updateOrgUser).toHaveBeenCalledWith("org-1", "u-1", { isActive: false });
  });

  describe("provisioning audit", () => {
    const userRecord: TScimUserRecord = {
      id: "u-1",
      email: "a@corp.com",
      firstName: "A",
      lastName: "B",
      isActive: true,
      externalId: null,
      createdAt: now,
      updatedAt: now
    };

    it("records a platform-actor audit event carrying the token id for each user change", async () => {
      const recordScimAudit = vi.fn().mockResolvedValue(undefined);
      const dal = makeBaseDal({
        findOrgUserByEmail: vi.fn().mockResolvedValue(null),
        createOrLinkOrgUser: vi.fn().mockResolvedValue(userRecord),
        removeOrgUser: vi.fn().mockResolvedValue(true),
        findOrgUserById: vi.fn().mockResolvedValue(userRecord)
      });
      const service = scimCeServiceFactory({
        scimCeDAL: dal,
        orgPermissionService: makePerm(true),
        recordScimAudit
      });
      const base = { orgId: "org-1", tokenId: "tok-1", baseUrl: "http://x/api/v1/ce/scim/v2" };

      await service.createScimUser({ ...base, payload: { userName: "a@corp.com" } });
      await service.deleteScimUser({ ...base, userId: "u-1" });

      expect(recordScimAudit).toHaveBeenNthCalledWith(1, {
        orgId: "org-1",
        type: "ce-scim-user-create",
        metadata: { tokenId: "tok-1", resourceId: "u-1", summary: expect.stringContaining("a@corp.com") }
      });
      expect(recordScimAudit).toHaveBeenNthCalledWith(
        2,
        expect.objectContaining({ orgId: "org-1", type: "ce-scim-user-delete" })
      );
    });

    it("keeps provisioning working when recording the audit event fails", async () => {
      const dal = makeBaseDal({
        findOrgUserByEmail: vi.fn().mockResolvedValue(null),
        createOrLinkOrgUser: vi.fn().mockResolvedValue(userRecord)
      });
      const service = scimCeServiceFactory({
        scimCeDAL: dal,
        orgPermissionService: makePerm(true),
        recordScimAudit: vi.fn().mockRejectedValue(new Error("buffer down"))
      });
      await expect(
        service.createScimUser({
          orgId: "org-1",
          tokenId: "tok-1",
          baseUrl: "http://x/api/v1/ce/scim/v2",
          payload: { userName: "a@corp.com" }
        })
      ).resolves.toMatchObject({ id: "u-1" });
    });
  });

  describe("email changes", () => {
    const current: TScimUserRecord = {
      id: "u-1",
      email: "old@corp.com",
      firstName: "A",
      lastName: "B",
      isActive: true,
      externalId: null,
      createdAt: now,
      updatedAt: now
    };
    const patchEmail = (dal: TScimCeDALFactory, userName: string) =>
      scimCeServiceFactory({ scimCeDAL: dal, orgPermissionService: makePerm(true) }).patchScimUser({
        orgId: "org-1",
        tokenId: "tok-1",
        userId: "u-1",
        baseUrl: "http://localhost:8088/api/v1/ce/scim/v2",
        operations: [{ op: "replace", path: "userName", value: userName }]
      });

    it("renames an account between owned domains when SSO is enforced", async () => {
      const dal = makeBaseDal({
        findOrgUserById: vi.fn().mockResolvedValue(current),
        updateOrgUser: vi.fn().mockResolvedValue({ ...current, email: "new@corp.com" })
      });
      await patchEmail(dal, "new@corp.com");
      expect(dal.updateOrgUser).toHaveBeenCalledWith("org-1", "u-1", { email: "new@corp.com" });
    });

    it("rejects the rename when SSO is not enforced and never writes", async () => {
      const dal = makeBaseDal({
        findOrgUserById: vi.fn().mockResolvedValue(current),
        findEmailChangeContext: vi
          .fn()
          .mockResolvedValue({ authEnforced: false, verifiedDomains: ["corp.com"], occupiedByOtherUser: false })
      });
      await expect(patchEmail(dal, "new@corp.com")).rejects.toMatchObject({ statusCode: 400 });
      expect(dal.updateOrgUser).not.toHaveBeenCalled();
    });

    it("answers 409 uniqueness when another account holds the address", async () => {
      const dal = makeBaseDal({
        findOrgUserById: vi.fn().mockResolvedValue(current),
        findEmailChangeContext: vi
          .fn()
          .mockResolvedValue({ authEnforced: true, verifiedDomains: ["corp.com"], occupiedByOtherUser: true })
      });
      await expect(patchEmail(dal, "new@corp.com")).rejects.toMatchObject({
        statusCode: 409,
        scimType: "uniqueness"
      });
      expect(dal.updateOrgUser).not.toHaveBeenCalled();
    });

    it("drops an unchanged address from the update instead of rewriting it", async () => {
      const dal = makeBaseDal({
        findOrgUserById: vi.fn().mockResolvedValue(current),
        updateOrgUser: vi.fn().mockResolvedValue(current)
      });
      await patchEmail(dal, "OLD@corp.com");
      expect(dal.updateOrgUser).toHaveBeenCalledWith("org-1", "u-1", {});
    });
  });

  it("creates SCIM groups and patches member additions and filter-path removals", async () => {
    const groupRecord: TScimGroupRecord = {
      id: "g-1",
      name: "SCIM Platform",
      slug: "scim-platform",
      externalId: "ext-g-1",
      members: [{ userId: "u-1", email: "scim.user@example.com" }],
      createdAt: now,
      updatedAt: now
    };
    const dal = makeBaseDal({
      createOrgGroup: vi.fn().mockResolvedValue(groupRecord),
      findOrgGroupById: vi.fn().mockResolvedValue(groupRecord),
      updateOrgGroup: vi.fn().mockResolvedValue({ ...groupRecord, members: [] })
    });
    const service = scimCeServiceFactory({ scimCeDAL: dal, orgPermissionService: makePerm(true) });

    const created = await service.createScimGroup({
      orgId: "org-1",
      tokenId: "tok-1",
      baseUrl: "http://localhost:8088/api/v1/ce/scim/v2",
      payload: {
        displayName: "SCIM Platform",
        externalId: "ext-g-1",
        members: [{ value: "u-1" }]
      }
    });
    expect(created.displayName).toBe("SCIM Platform");
    expect(created.members).toHaveLength(1);

    await service.patchScimGroup({
      orgId: "org-1",
      tokenId: "tok-1",
      groupId: "g-1",
      baseUrl: "http://localhost:8088/api/v1/ce/scim/v2",
      operations: [
        { op: "add", path: "members", value: [{ value: "u-2" }] },
        { op: "remove", path: 'members[value eq "u-1"]' }
      ]
    });

    expect(dal.updateOrgGroup).toHaveBeenCalledWith(
      "org-1",
      "g-1",
      expect.objectContaining({
        addMemberUserIds: ["u-2"],
        removeMemberUserIds: ["u-1"]
      })
    );
  });
});
