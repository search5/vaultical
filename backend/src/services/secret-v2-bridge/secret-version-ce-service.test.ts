import { describe, expect, it, vi } from "vitest";

import { SecretType } from "@app/db/schemas";
import { Permission } from "@app/domains/platform/access-control/ce/module";
import {
  actorContext,
  actorOrg,
  userPrincipal
} from "@app/domains/platform/organizations/ce/testing/actor-context-fixture";
import {
  ProjectPermissionActions,
  ProjectPermissionCommitsActions,
  ProjectPermissionSecretActions,
  ProjectPermissionSub
} from "@app/domains/platform/projects/ce/module";
import { BadRequestError, ForbiddenRequestError, NotFoundError } from "@app/lib/errors";

import { secretVersionCeServiceFactory } from "./secret-version-ce-service";

vi.mock("@app/lib/config/env", () => ({
  getConfig: vi.fn(() => ({
    isCloud: false,
    SECRET_SIZE_LIMIT_MODE: "off",
    SECRET_VALUE_MAX_BYTES: 1024 * 1024
  }))
}));

type TDeps = Parameters<typeof secretVersionCeServiceFactory>[0];

const fullPermission = Permission.fromRules({
  rules: [
    { action: ProjectPermissionCommitsActions.Read, subject: ProjectPermissionSub.Commits },
    { action: ProjectPermissionSecretActions.DescribeSecret, subject: ProjectPermissionSub.Secrets },
    { action: ProjectPermissionSecretActions.ReadValue, subject: ProjectPermissionSub.Secrets },
    { action: ProjectPermissionSecretActions.Edit, subject: ProjectPermissionSub.Secrets },
    { action: ProjectPermissionActions.Read, subject: ProjectPermissionSub.Settings },
    { action: ProjectPermissionActions.Edit, subject: ProjectPermissionSub.Settings }
  ] as never
});

const commitsOnlyPermission = Permission.fromRules({
  rules: [
    { action: ProjectPermissionCommitsActions.Read, subject: ProjectPermissionSub.Commits },
    { action: ProjectPermissionSecretActions.DescribeSecret, subject: ProjectPermissionSub.Secrets }
  ] as never
});

const noPermission = Permission.fromRules({ rules: [] as never });

const makeActor = (userId = "user-1") =>
  actorContext({ principal: userPrincipal({ id: userId }), org: actorOrg({ id: "org-1" }) });

const makeVersionRow = (overrides: Record<string, unknown> = {}) => ({
  id: "ver-1",
  secretId: "sec-1",
  version: 1,
  key: "DB_PASSWORD",
  encryptedValue: Buffer.from("v1-secret"),
  encryptedComment: Buffer.from("initial"),
  skipMultilineEncoding: false,
  type: SecretType.Shared,
  userId: null,
  isRedacted: false,
  redactedAt: null,
  redactedByUserId: null,
  createdAt: new Date("2026-01-01T00:00:00.000Z"),
  updatedAt: new Date("2026-01-01T00:00:00.000Z"),
  tags: [{ id: "tag-1", slug: "prod", color: "#fff", name: "prod" }],
  ...overrides
});

const makeDeps = ({
  permission = fullPermission,
  secret = {
    id: "sec-1",
    key: "DB_PASSWORD",
    version: 2,
    type: SecretType.Shared,
    userId: null as string | null,
    folderId: "folder-1",
    encryptedValue: Buffer.from("v2-secret"),
    tags: [{ id: "tag-1", slug: "prod" }]
  },
  versions = [
    makeVersionRow({ id: "ver-1", version: 1, encryptedValue: Buffer.from("v1-secret") }),
    makeVersionRow({
      id: "ver-2",
      version: 2,
      encryptedValue: Buffer.from("v2-secret"),
      encryptedComment: Buffer.from("rotated"),
      createdAt: new Date("2026-01-02T00:00:00.000Z")
    })
  ],
  retentionPolicy = null as {
    projectId: string;
    maxVersions: number | null;
    retentionDays: number | null;
    updatedAt: Date;
  } | null
} = {}) => {
  const decryptor = vi.fn(({ cipherTextBlob }: { cipherTextBlob: Buffer }) => cipherTextBlob);
  const updateSecret = vi.fn().mockResolvedValue({
    id: "sec-1",
    version: 3,
    secretKey: "DB_PASSWORD",
    secretComment: "initial",
    skipMultilineEncoding: false
  });
  const tx = { isTx: true };
  const emitPolicyChanged = vi.fn().mockResolvedValue(undefined);
  const deleteVersions = vi.fn().mockResolvedValue([]);
  const upsertRetention = vi
    .fn()
    .mockImplementation(
      async (input: { projectId: string; maxVersions: number | null; retentionDays: number | null }) => ({
        ...input,
        updatedAt: new Date("2026-01-03T00:00:00.000Z")
      })
    );

  const deps = {
    secretDAL: {
      findOne: vi.fn().mockResolvedValue(secret)
    },
    folderDAL: {
      findById: vi.fn().mockResolvedValue({
        id: "folder-1",
        projectId: "proj-1",
        environment: { envSlug: "dev" }
      }),
      findSecretPathByFolderIds: vi.fn().mockResolvedValue([{ id: "folder-1", path: "/app" }])
    },
    secretVersionDAL: {
      findVersionsBySecretIdWithActors: vi.fn().mockResolvedValue(versions),
      find: vi.fn().mockResolvedValue(versions),
      delete: deleteVersions
    },
    tx,
    emitPolicyChanged,
    secretVersionRetentionDAL: {
      transaction: vi.fn().mockImplementation(async (fn: (t: unknown) => Promise<unknown>) => fn(tx)),
      findByProjectId: vi.fn().mockResolvedValue(retentionPolicy),
      upsert: upsertRetention,
      findAllActivePolicies: vi.fn().mockResolvedValue(retentionPolicy ? [retentionPolicy] : []),
      findSecretIdsByProjectId: vi.fn().mockResolvedValue(["sec-1"])
    },
    kmsDataKeyService: {
      createCipherPairWithDataKey: vi.fn().mockResolvedValue({ decryptor })
    },
    secretsPermissionService: {
      getSecretsPermission: vi.fn().mockResolvedValue({ permission })
    },
    projectPermissionService: {
      getProjectPermission: vi.fn().mockResolvedValue(permission)
    },
    secretService: {
      updateSecret
    }
  };

  return {
    service: secretVersionCeServiceFactory(deps as unknown as TDeps),
    deps,
    updateSecret,
    deleteVersions,
    upsertRetention
  };
};

describe("secretVersionCeService", () => {
  describe("diffSecretVersions", () => {
    it("returns full diff when actor has Commits:Read and Secrets:ReadValue", async () => {
      const { service } = makeDeps();

      const diff = await service.diffSecretVersions({
        actor: makeActor(),
        secretId: "sec-1",
        fromVersion: 1,
        toVersion: 2
      });

      expect(diff.valueChanged).toBe(true);
      expect(diff.commentChanged).toBe(true);
      expect(diff.from.value).toBe("v1-secret");
      expect(diff.to.value).toBe("v2-secret");
    });

    it("hides values when actor lacks Secrets:ReadValue but has Commits:Read", async () => {
      const { service } = makeDeps({ permission: commitsOnlyPermission });

      const diff = await service.diffSecretVersions({
        actor: makeActor(),
        secretId: "sec-1",
        fromVersion: 1,
        toVersion: 2
      });

      expect(diff.valueChanged).toBe(true);
      expect(diff.from.secretValueHidden).toBe(true);
      expect(diff.from.value).toBeNull();
      expect(diff.to.value).toBeNull();
    });

    it("throws ForbiddenRequestError when actor lacks Commits:Read", async () => {
      const { service } = makeDeps({ permission: noPermission });

      await expect(
        service.diffSecretVersions({
          actor: makeActor(),
          secretId: "sec-1",
          fromVersion: 1,
          toVersion: 2
        })
      ).rejects.toThrow(ForbiddenRequestError);
    });

    it("throws ForbiddenRequestError for another user's personal secret", async () => {
      const { service } = makeDeps({
        secret: {
          id: "sec-1",
          key: "MY_KEY",
          version: 2,
          type: SecretType.Personal,
          userId: "owner-user",
          folderId: "folder-1",
          encryptedValue: Buffer.from("v2"),
          tags: []
        }
      });

      await expect(
        service.diffSecretVersions({
          actor: makeActor("other-user"),
          secretId: "sec-1",
          fromVersion: 1,
          toVersion: 2
        })
      ).rejects.toThrow(ForbiddenRequestError);
    });

    it("throws NotFoundError when secret or requested version does not exist", async () => {
      const { service } = makeDeps({ versions: [makeVersionRow({ version: 1 })] });

      await expect(
        service.diffSecretVersions({
          actor: makeActor(),
          secretId: "sec-1",
          fromVersion: 1,
          toVersion: 99
        })
      ).rejects.toThrow(NotFoundError);
    });
  });

  describe("rollbackSecretVersion", () => {
    it("atomically restores target version via updateSecret and applies retention pruning", async () => {
      const { service, updateSecret, deleteVersions } = makeDeps({
        retentionPolicy: {
          projectId: "proj-1",
          maxVersions: 1,
          retentionDays: null,
          updatedAt: new Date("2026-01-01T00:00:00.000Z")
        }
      });

      const result = await service.rollbackSecretVersion({
        actor: makeActor(),
        secretId: "sec-1",
        version: 1,
        allowRedacted: false
      });

      expect(updateSecret).toHaveBeenCalledWith(
        expect.objectContaining({
          projectId: "proj-1",
          environment: "dev",
          secretPath: "/app",
          secretName: "DB_PASSWORD",
          secretValue: "v1-secret",
          secretComment: "initial",
          skipMultilineEncoding: false,
          type: SecretType.Shared,
          tagIds: ["tag-1"]
        })
      );
      expect(result.restoredFromVersion).toBe(1);
      expect(result.secret.version).toBe(3);
      expect(deleteVersions).toHaveBeenCalledWith({ $in: { id: ["ver-1"] } });
    });

    it("throws ForbiddenRequestError when actor lacks Secrets:Edit", async () => {
      const { service } = makeDeps({ permission: commitsOnlyPermission });

      await expect(
        service.rollbackSecretVersion({
          actor: makeActor(),
          secretId: "sec-1",
          version: 1,
          allowRedacted: false
        })
      ).rejects.toThrow(ForbiddenRequestError);
    });

    it("throws BadRequestError when rolling back to current version", async () => {
      const { service } = makeDeps();

      await expect(
        service.rollbackSecretVersion({
          actor: makeActor(),
          secretId: "sec-1",
          version: 2,
          allowRedacted: false
        })
      ).rejects.toThrow(BadRequestError);
    });
  });

  describe("retention policy management", () => {
    it("returns default unlimited policy when no row exists", async () => {
      const { service } = makeDeps({ retentionPolicy: null });

      const policy = await service.getRetentionPolicy({ actor: makeActor(), projectId: "proj-1" });

      expect(policy).toEqual({
        projectId: "proj-1",
        maxVersions: null,
        retentionDays: null,
        updatedAt: null
      });
    });

    it("saves the policy and announces the change in one transaction without pruning inline", async () => {
      const { service, upsertRetention, deleteVersions, deps } = makeDeps({
        retentionPolicy: {
          projectId: "proj-1",
          maxVersions: 1,
          retentionDays: null,
          updatedAt: new Date("2026-01-01T00:00:00.000Z")
        }
      });

      const policy = await service.upsertRetentionPolicy({
        actor: makeActor(),
        projectId: "proj-1",
        maxVersions: 1,
        retentionDays: 90
      });

      expect(upsertRetention).toHaveBeenCalledWith(
        { projectId: "proj-1", maxVersions: 1, retentionDays: 90 },
        deps.tx
      );
      expect(deps.emitPolicyChanged).toHaveBeenCalledWith("proj-1", deps.tx);
      expect(policy.maxVersions).toBe(1);
      expect(policy.retentionDays).toBe(90);
      expect(deleteVersions).not.toHaveBeenCalled();
    });

    it("prunes all projects with active retention policies for scheduled cleanup", async () => {
      const { service, deleteVersions } = makeDeps({
        retentionPolicy: {
          projectId: "proj-1",
          maxVersions: 1,
          retentionDays: null,
          updatedAt: new Date("2026-01-01T00:00:00.000Z")
        }
      });

      const summary = await service.pruneAllProjectsWithPolicies();

      expect(summary).toEqual({ projectsProcessed: 1, prunedCount: 1 });
      expect(deleteVersions).toHaveBeenCalledWith({ $in: { id: ["ver-1"] } });
    });

    it("rejects out-of-range retention values", async () => {
      const { service } = makeDeps();

      await expect(
        service.upsertRetentionPolicy({
          actor: makeActor(),
          projectId: "proj-1",
          maxVersions: 1001,
          retentionDays: null
        })
      ).rejects.toThrow(BadRequestError);

      await expect(
        service.upsertRetentionPolicy({
          actor: makeActor(),
          projectId: "proj-1",
          maxVersions: null,
          retentionDays: 4000
        })
      ).rejects.toThrow(BadRequestError);
    });
  });
});
