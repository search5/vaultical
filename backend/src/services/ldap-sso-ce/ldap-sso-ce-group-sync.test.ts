import { describe, expect, it, vi } from "vitest";

import { TLdapSsoCeDALFactory } from "./ldap-sso-ce-dal";
import { ldapSsoCeServiceFactory } from "./ldap-sso-ce-service";
import { TCeLdapConfigRow, TLdapClientAdapter, TLdapSearchEntry } from "./ldap-sso-ce-types";

vi.mock("@app/lib/logger", () => ({ logger: { info: vi.fn(), warn: vi.fn(), error: vi.fn() } }));

const row = (overrides: Partial<TCeLdapConfigRow> = {}): TCeLdapConfigRow =>
  ({
    id: "cfg-1",
    orgId: "org-1",
    isActive: true,
    url: "ldap://127.0.0.1:1389",
    bindDN: "cn=readonly,dc=example,dc=com",
    encryptedBindPass: Buffer.from("ENC:service-secret", "utf8"),
    searchBase: "ou=users,dc=example,dc=com",
    searchFilter: "(uid={{username}})",
    uniqueUserAttribute: "uid",
    emailAttribute: "mail",
    firstNameAttribute: "givenName",
    lastNameAttribute: "sn",
    groupSearchBase: "ou=groups,dc=example,dc=com",
    groupSearchFilter: "(|(member={{dn}})(memberUid={{username}}))",
    groupNameAttribute: "cn",
    caCert: null,
    tlsRejectUnauthorized: true,
    allowedEmailDomains: [],
    autoProvisionUsers: true,
    manageGroupMemberships: true,
    pruneRemovedGroupMemberships: true,
    createdAt: new Date(),
    updatedAt: new Date(),
    ...overrides
  }) as TCeLdapConfigRow;

const kms = {
  createCipherPairWithDataKey: vi.fn().mockResolvedValue({
    decryptor: ({ cipherTextBlob }: { cipherTextBlob: Buffer }) =>
      Buffer.from(cipherTextBlob.toString("utf8").replace(/^ENC:/, ""), "utf8")
  })
};

const build = (opts: {
  config?: TCeLdapConfigRow | null;
  members?: { userId: string; externalId: string }[];
  links?: { userId: string; groupId: string }[];
  users?: Record<string, TLdapSearchEntry | null>;
  groupsByUser?: Record<string, string[]>;
  bindFails?: boolean;
}) => {
  const applyGroupMembershipChanges = vi.fn().mockResolvedValue(undefined);
  const markGroupSynced = vi.fn().mockResolvedValue(undefined);
  const dal = {
    findByOrgId: vi.fn().mockResolvedValue(opts.config === undefined ? row() : opts.config),
    listLdapAliasMembers: vi.fn().mockResolvedValue(opts.members ?? []),
    listOrgGroups: vi.fn().mockResolvedValue([
      { id: "g1", slug: "engineers", name: "Engineers" },
      { id: "g2", slug: "ops", name: "Ops" }
    ]),
    listUserGroupLinks: vi.fn().mockResolvedValue(opts.links ?? []),
    applyGroupMembershipChanges,
    markGroupSynced
  } as unknown as TLdapSsoCeDALFactory;

  const search = vi.fn(async (base: string, o: { filter: string }) => {
    if (base.startsWith("ou=users")) {
      const uid = /\(uid=([^)]*)\)/.exec(o.filter)?.[1] ?? "";
      const entry = (opts.users ?? {})[uid];
      return entry ? [entry] : [];
    }
    const uidInFilter = /memberUid=([^)]*)\)/.exec(o.filter)?.[1] ?? "";
    return (opts.groupsByUser?.[uidInFilter] ?? []).map((cn) => ({ dn: `cn=${cn}`, attributes: { cn } }));
  });
  const adapter: TLdapClientAdapter = {
    connect: vi.fn().mockResolvedValue({
      bind: opts.bindFails ? vi.fn().mockRejectedValue(new Error("invalid credentials")) : vi.fn(),
      search,
      close: vi.fn()
    })
  };
  const requestGroupSync = vi.fn().mockResolvedValue(undefined);
  const service = ldapSsoCeServiceFactory({
    ldapSsoCeDAL: dal,
    orgPermissionService: { getOrgPermission: vi.fn() } as never,
    kmsDataKeyService: kms as never,
    ssoCeSessionService: { provisionAndIssueTokens: vi.fn() },
    ldapClientAdapter: adapter,
    requestGroupSync
  });
  return { service, applyGroupMembershipChanges, markGroupSynced, dal, requestGroupSync };
};

const alice: TLdapSearchEntry = { dn: "uid=alice,ou=users,dc=example,dc=com", attributes: { uid: "alice" } };

describe("ldap group sync", () => {
  it("adds directory groups and revokes the ones the directory dropped when pruning is on", async () => {
    const { service, applyGroupMembershipChanges, markGroupSynced } = build({
      members: [{ userId: "u-1", externalId: "alice" }],
      links: [{ userId: "u-1", groupId: "g2" }],
      users: { alice },
      groupsByUser: { alice: ["engineers"] }
    });
    const summary = await service.syncGroups({ orgId: "org-1" });
    expect(applyGroupMembershipChanges).toHaveBeenCalledWith("org-1", "u-1", { toAdd: ["g1"], toRemove: ["g2"] });
    expect(summary).toMatchObject({ checked: 1, added: 1, removed: 1, missingFromDirectory: 0 });
    expect(markGroupSynced).toHaveBeenCalledWith("org-1", expect.any(Date));
  });

  it("keeps existing memberships when pruning is off", async () => {
    const { service, applyGroupMembershipChanges } = build({
      config: row({ pruneRemovedGroupMemberships: false }),
      members: [{ userId: "u-1", externalId: "alice" }],
      links: [{ userId: "u-1", groupId: "g2" }],
      users: { alice },
      groupsByUser: { alice: ["engineers"] }
    });
    await service.syncGroups({ orgId: "org-1" });
    expect(applyGroupMembershipChanges).toHaveBeenCalledWith("org-1", "u-1", { toAdd: ["g1"], toRemove: [] });
  });

  it("revokes groups of a user missing from the directory but leaves the organization membership alone", async () => {
    const { service, applyGroupMembershipChanges, dal } = build({
      members: [{ userId: "u-2", externalId: "bob" }],
      links: [{ userId: "u-2", groupId: "g1" }],
      users: { bob: null }
    });
    const summary = await service.syncGroups({ orgId: "org-1" });
    expect(applyGroupMembershipChanges).toHaveBeenCalledWith("org-1", "u-2", { toAdd: [], toRemove: ["g1"] });
    expect(summary.missingFromDirectory).toBe(1);
    expect(Object.keys(dal)).not.toContain("removeOrgMember");
  });

  it("does nothing when the configuration is gone, inactive, or not managing groups", async () => {
    const configs = [
      null,
      row({ isActive: false }),
      row({ manageGroupMemberships: false }),
      row({ groupSearchBase: null })
    ];
    const runs = await Promise.all(
      configs.map(async (config) => {
        const built = build({ config });
        return { built, summary: await built.service.syncGroups({ orgId: "org-1" }) };
      })
    );
    runs.forEach(({ built, summary }) => {
      expect(summary).toMatchObject({ skipped: true });
      expect(built.applyGroupMembershipChanges).not.toHaveBeenCalled();
      expect(built.markGroupSynced).not.toHaveBeenCalled();
    });
  });

  it("throws when the directory cannot be bound, so the outbox retries, and does not stamp the sync", async () => {
    const { service, markGroupSynced } = build({ bindFails: true, members: [{ userId: "u", externalId: "a" }] });
    await expect(service.syncGroups({ orgId: "org-1" })).rejects.toThrow(/directory connection failed/i);
    expect(markGroupSynced).not.toHaveBeenCalled();
  });
});

describe("ldap sync now", () => {
  const actor = { org: { id: "org-1" } } as never;
  const withPermission = (allowed: boolean) => {
    const { service, requestGroupSync } = build({});
    const guarded = ldapSsoCeServiceFactory({
      ldapSsoCeDAL: { findByOrgId: vi.fn().mockResolvedValue(row()) } as never,
      orgPermissionService: {
        getOrgPermission: vi.fn().mockResolvedValue({ assert: vi.fn(() => {
      if (!allowed) throw new Error("You do not have permission");
    }) })
      } as never,
      kmsDataKeyService: kms as never,
      ssoCeSessionService: { provisionAndIssueTokens: vi.fn() },
      requestGroupSync
    });
    return { service: guarded, requestGroupSync, unused: service };
  };

  it("requests a sync for the actor's organization when SSO can be edited", async () => {
    const { service, requestGroupSync } = withPermission(true);
    await expect(service.requestSyncNow(actor)).resolves.toEqual({ requested: true });
    expect(requestGroupSync).toHaveBeenCalledWith("org-1");
  });

  it("refuses without permission and emits nothing", async () => {
    const { service, requestGroupSync } = withPermission(false);
    await expect(service.requestSyncNow(actor)).rejects.toThrow(/permission/);
    expect(requestGroupSync).not.toHaveBeenCalled();
  });

  it("refuses when group management is not enabled for the directory", async () => {
    const guarded = ldapSsoCeServiceFactory({
      ldapSsoCeDAL: { findByOrgId: vi.fn().mockResolvedValue(row({ manageGroupMemberships: false })) } as never,
      orgPermissionService: {
        getOrgPermission: vi.fn().mockResolvedValue({ assert: vi.fn() })
      } as never,
      kmsDataKeyService: kms as never,
      ssoCeSessionService: { provisionAndIssueTokens: vi.fn() },
      requestGroupSync: vi.fn()
    });
    await expect(guarded.requestSyncNow(actor)).rejects.toThrow(/group/i);
  });
});
