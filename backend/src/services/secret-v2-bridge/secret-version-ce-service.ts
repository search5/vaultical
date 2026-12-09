import { SecretType } from "@app/db/schemas";
import { KmsDataKey, TKmsDataKeyService } from "@app/domains/platform/kms-core/ce/module";
import {
  ProjectPermissionActions,
  ProjectPermissionCommitsActions,
  ProjectPermissionSecretActions,
  ProjectPermissionSub,
  TProjectPermissionService
} from "@app/domains/platform/projects/ce/module";
import { SecretReadAccess, TSecretsPermissionService } from "@app/domains/secrets-manager/secrets/ce/module";
import { TActorContext } from "@app/domains/lib/actor-context";
import { BadRequestError, ForbiddenRequestError, NotFoundError } from "@app/lib/errors";
import { TSecretFolderDALFactory } from "@app/services/secret-folder/secret-folder-dal";

import { assertRestoredValueWithinSizeLimit } from "./secret-size-limit-fns";
import { TSecretV2BridgeDALFactory } from "./secret-v2-bridge-dal";
import { TSecretV2BridgeServiceFactory } from "./secret-v2-bridge-service";
import {
  buildPitrRollbackPlan,
  filterPitrEligibleChanges,
  selectPitrCommitsToPrune,
  TPitrCommitChangeInput,
  TPitrSnapshotPayload
} from "./secret-pitr-ce-fns";
import { TSecretPitrCeDALFactory } from "./secret-pitr-ce-dal";
import {
  computeSecretVersionDiff,
  selectVersionsToPrune,
  TSecretVersionSnapshot,
  validateSecretVersionRollback
} from "./secret-version-ce-fns";
import { TSecretVersionV2DALFactory } from "./secret-version-dal";
import { TSecretVersionRetentionDALFactory } from "./secret-version-retention-dal";

const MAX_VERSIONS_LIMIT = 1000;
const MAX_RETENTION_DAYS_LIMIT = 3650;

type TSecretVersionCeServiceDeps = {
  secretDAL: Pick<TSecretV2BridgeDALFactory, "findOne">;
  folderDAL: Pick<TSecretFolderDALFactory, "findById" | "findSecretPathByFolderIds">;
  secretVersionDAL: Pick<TSecretVersionV2DALFactory, "findVersionsBySecretIdWithActors" | "find" | "delete">;
  secretVersionRetentionDAL: Pick<
    TSecretVersionRetentionDALFactory,
    "findByProjectId" | "upsert" | "findAllActivePolicies" | "findSecretIdsByProjectId"
  >;
  secretPitrDAL?: TSecretPitrCeDALFactory;
  kmsDataKeyService: Pick<TKmsDataKeyService, "createCipherPairWithDataKey">;
  secretsPermissionService: Pick<TSecretsPermissionService, "getSecretsPermission">;
  projectPermissionService: Pick<TProjectPermissionService, "getProjectPermission">;
  secretService: Pick<TSecretV2BridgeServiceFactory, "updateSecret"> &
    Partial<Pick<TSecretV2BridgeServiceFactory, "createSecret" | "deleteSecret">>;
};

export type TSecretVersionCeServiceFactory = ReturnType<typeof secretVersionCeServiceFactory>;

export const secretVersionCeServiceFactory = ({
  secretDAL,
  folderDAL,
  secretVersionDAL,
  secretVersionRetentionDAL,
  secretPitrDAL,
  kmsDataKeyService,
  secretsPermissionService,
  projectPermissionService,
  secretService
}: TSecretVersionCeServiceDeps) => {
  const resolveSecretContext = async ({ actor, secretId }: { actor: TActorContext; secretId: string }) => {
    const secret = await secretDAL.findOne({ id: secretId });
    if (!secret) {
      throw new NotFoundError({ message: `Secret with ID '${secretId}' not found` });
    }

    const folder = await folderDAL.findById(secret.folderId);
    if (!folder) {
      throw new NotFoundError({ message: `Folder for secret '${secretId}' not found` });
    }

    const [folderWithPath] = await folderDAL.findSecretPathByFolderIds(folder.projectId, [folder.id]);
    if (!folderWithPath) {
      throw new NotFoundError({ message: `Folder path for secret '${secretId}' not found` });
    }

    const { permission } = await secretsPermissionService.getSecretsPermission({
      actor,
      projectId: folder.projectId
    });

    const canReadCommits = permission.can({
      action: ProjectPermissionCommitsActions.Read,
      subject: ProjectPermissionSub.Commits,
      fields: {
        environment: folder.environment.envSlug,
        secretPath: folderWithPath.path
      }
    });

    if (!canReadCommits) {
      throw new ForbiddenRequestError({ message: "You do not have permission to read secret versions" });
    }

    if (secret.type === SecretType.Personal && secret.userId !== actor.principal.id) {
      throw new ForbiddenRequestError({ message: "You are not allowed to access this personal secret" });
    }

    return {
      secret,
      folder,
      secretPath: folderWithPath.path,
      environment: folder.environment.envSlug,
      permission
    };
  };

  const diffSecretVersions = async ({
    actor,
    secretId,
    fromVersion,
    toVersion
  }: {
    actor: TActorContext;
    secretId: string;
    fromVersion: number;
    toVersion: number;
  }) => {
    if (fromVersion === toVersion) {
      throw new BadRequestError({
        message: `Cannot compare version ${fromVersion} with itself. Choose two different versions.`
      });
    }

    const { secret, folder, secretPath, environment, permission } = await resolveSecretContext({ actor, secretId });

    const rows = await secretVersionDAL.findVersionsBySecretIdWithActors({
      secretId,
      projectId: folder.projectId,
      secretVersions: [String(fromVersion), String(toVersion)]
    });

    const fromRow = rows.find((row) => row.version === fromVersion);
    const toRow = rows.find((row) => row.version === toVersion);

    if (!fromRow) {
      throw new NotFoundError({ message: `Secret version ${fromVersion} for secret '${secretId}' not found` });
    }
    if (!toRow) {
      throw new NotFoundError({ message: `Secret version ${toVersion} for secret '${secretId}' not found` });
    }

    const { decryptor } = await kmsDataKeyService.createCipherPairWithDataKey({
      type: KmsDataKey.SecretManager,
      projectId: folder.projectId
    });

    const toSnapshot = (row: (typeof rows)[number]): TSecretVersionSnapshot => {
      const secretValueHidden = [row, secret].some(
        ({ key, tags }) =>
          !SecretReadAccess.can(permission, ProjectPermissionSecretActions.ReadValue, {
            environment,
            secretPath,
            secretName: key,
            ...(tags?.length && {
              secretTags: tags.map((tag) => tag.slug)
            })
          })
      );

      return {
        version: row.version,
        key: row.key,
        value: row.encryptedValue ? decryptor({ cipherTextBlob: row.encryptedValue }).toString() : "",
        comment: row.encryptedComment ? decryptor({ cipherTextBlob: row.encryptedComment }).toString() : "",
        skipMultilineEncoding: Boolean(row.skipMultilineEncoding),
        tags: row.tags?.map((tag) => tag.slug) ?? [],
        isRedacted: Boolean(row.isRedacted),
        secretValueHidden,
        createdAt: row.createdAt
      };
    };

    return computeSecretVersionDiff({
      secretId,
      from: toSnapshot(fromRow),
      to: toSnapshot(toRow)
    });
  };

  const pruneVersionsForSecret = async ({
    secretId,
    projectId,
    now = new Date()
  }: {
    secretId: string;
    projectId: string;
    now?: Date;
  }) => {
    const policy = await secretVersionRetentionDAL.findByProjectId(projectId);
    if (!policy || (policy.maxVersions === null && policy.retentionDays === null)) {
      return { prunedCount: 0 };
    }

    const versions = await secretVersionDAL.find({ secretId });
    const idsToPrune = selectVersionsToPrune({
      versions: versions.map((v) => ({ id: v.id, version: v.version, createdAt: v.createdAt })),
      policy: {
        maxVersions: policy.maxVersions,
        retentionDays: policy.retentionDays
      },
      now
    });

    if (!idsToPrune.length) {
      return { prunedCount: 0 };
    }

    await secretVersionDAL.delete({ $in: { id: idsToPrune } });
    return { prunedCount: idsToPrune.length };
  };

  const rollbackSecretVersion = async ({
    actor,
    secretId,
    version,
    allowRedacted = false
  }: {
    actor: TActorContext;
    secretId: string;
    version: number;
    allowRedacted?: boolean;
  }) => {
    const { secret, folder, secretPath, environment, permission } = await resolveSecretContext({ actor, secretId });

    const canEditSecret = permission.can({
      action: ProjectPermissionSecretActions.Edit,
      subject: ProjectPermissionSub.Secrets,
      fields: {
        environment,
        secretPath,
        secretName: secret.key,
        ...(secret.tags?.length && {
          secretTags: secret.tags.map((tag) => tag.slug)
        })
      }
    });

    if (!canEditSecret) {
      throw new ForbiddenRequestError({ message: "You do not have permission to roll back this secret" });
    }

    const rows = await secretVersionDAL.findVersionsBySecretIdWithActors({
      secretId,
      projectId: folder.projectId,
      secretVersions: [String(version)]
    });
    const targetRow = rows.find((row) => row.version === version);

    if (!targetRow) {
      throw new NotFoundError({ message: `Secret version ${version} for secret '${secretId}' not found` });
    }

    const { decryptor } = await kmsDataKeyService.createCipherPairWithDataKey({
      type: KmsDataKey.SecretManager,
      projectId: folder.projectId
    });

    const targetSnapshot: TSecretVersionSnapshot = {
      version: targetRow.version,
      key: targetRow.key,
      value: targetRow.encryptedValue ? decryptor({ cipherTextBlob: targetRow.encryptedValue }).toString() : "",
      comment: targetRow.encryptedComment ? decryptor({ cipherTextBlob: targetRow.encryptedComment }).toString() : "",
      skipMultilineEncoding: Boolean(targetRow.skipMultilineEncoding),
      tags: targetRow.tags?.map((tag) => tag.slug) ?? [],
      isRedacted: Boolean(targetRow.isRedacted),
      secretValueHidden: false,
      createdAt: targetRow.createdAt
    };

    const payload = validateSecretVersionRollback({
      currentVersion: secret.version,
      target: targetSnapshot,
      allowRedacted
    });

    assertRestoredValueWithinSizeLimit({
      key: payload.secretKey,
      restored: targetRow.isRedacted ? null : targetRow.encryptedValue,
      current: secret.encryptedValue
    });

    const updatedSecret = await secretService.updateSecret({
      actor,
      projectId: folder.projectId,
      environment,
      secretPath,
      secretName: secret.key,
      ...(payload.secretKey !== secret.key ? { newSecretName: payload.secretKey } : {}),
      secretValue: payload.secretValue,
      secretComment: payload.secretComment,
      skipMultilineEncoding: payload.skipMultilineEncoding,
      type: secret.type as SecretType,
      tagIds: targetRow.tags?.map((tag) => tag.id)
    });

    await pruneVersionsForSecret({ secretId, projectId: folder.projectId });

    return {
      secret: updatedSecret,
      restoredFromVersion: payload.restoredFromVersion,
      projectId: folder.projectId,
      environment,
      secretPath
    };
  };

  const pruneProjectVersions = async ({ projectId, now = new Date() }: { projectId: string; now?: Date }) => {
    const policy = await secretVersionRetentionDAL.findByProjectId(projectId);
    if (!policy || (policy.maxVersions === null && policy.retentionDays === null)) {
      return { prunedCount: 0 };
    }

    const secretIds = await secretVersionRetentionDAL.findSecretIdsByProjectId(projectId);
    let prunedCount = 0;

    for (const secretId of secretIds) {
      // eslint-disable-next-line no-await-in-loop
      const result = await pruneVersionsForSecret({ secretId, projectId, now });
      prunedCount += result.prunedCount;
    }

    return { prunedCount };
  };

  const getRetentionPolicy = async ({ actor, projectId }: { actor: TActorContext; projectId: string }) => {
    const permission = await projectPermissionService.getProjectPermission({ actor, projectId });
    permission.assert({ action: ProjectPermissionActions.Read, subject: ProjectPermissionSub.Settings });

    const row = await secretVersionRetentionDAL.findByProjectId(projectId);
    if (!row) {
      return {
        projectId,
        maxVersions: null,
        retentionDays: null,
        maxPitrCommits: null,
        pitrRetentionDays: null,
        updatedAt: null
      };
    }

    return {
      projectId: row.projectId,
      maxVersions: row.maxVersions,
      retentionDays: row.retentionDays,
      maxPitrCommits: row.maxPitrCommits ?? null,
      pitrRetentionDays: row.pitrRetentionDays ?? null,
      updatedAt: row.updatedAt
    };
  };

  const prunePitrCommitsForProject = async ({
    projectId,
    now = new Date()
  }: {
    projectId: string;
    now?: Date;
  }) => {
    if (!secretPitrDAL) return { prunedCommits: 0 };
    const policy = await secretVersionRetentionDAL.findByProjectId(projectId);
    if (!policy || (policy.maxPitrCommits === null && policy.pitrRetentionDays === null)) {
      return { prunedCommits: 0 };
    }
    const allCommits = await secretPitrDAL.listCommitsByProjectId(projectId);
    const byFolder = new Map<string, typeof allCommits>();
    for (const c of allCommits) {
      const key = `${c.envSlug}:${c.folderId}`;
      const list = byFolder.get(key) ?? [];
      list.push(c);
      byFolder.set(key, list);
    }
    const idsToDelete: string[] = [];
    for (const folderCommits of byFolder.values()) {
      idsToDelete.push(
        ...selectPitrCommitsToPrune({
          commits: folderCommits,
          maxPitrCommits: policy.maxPitrCommits ?? null,
          pitrRetentionDays: policy.pitrRetentionDays ?? null,
          now
        })
      );
    }
    const prunedCommits = await secretPitrDAL.deleteCommitsByIds(idsToDelete);
    return { prunedCommits };
  };

  const upsertRetentionPolicy = async ({
    actor,
    projectId,
    maxVersions,
    retentionDays,
    maxPitrCommits = null,
    pitrRetentionDays = null
  }: {
    actor: TActorContext;
    projectId: string;
    maxVersions: number | null;
    retentionDays: number | null;
    maxPitrCommits?: number | null;
    pitrRetentionDays?: number | null;
  }) => {
    const permission = await projectPermissionService.getProjectPermission({ actor, projectId });
    permission.assert({ action: ProjectPermissionActions.Edit, subject: ProjectPermissionSub.Settings });

    if (maxVersions !== null && (!Number.isInteger(maxVersions) || maxVersions < 1 || maxVersions > MAX_VERSIONS_LIMIT)) {
      throw new BadRequestError({
        message: `maxVersions must be an integer between 1 and ${MAX_VERSIONS_LIMIT}, or null for unlimited.`
      });
    }

    if (
      retentionDays !== null &&
      (!Number.isInteger(retentionDays) || retentionDays < 1 || retentionDays > MAX_RETENTION_DAYS_LIMIT)
    ) {
      throw new BadRequestError({
        message: `retentionDays must be an integer between 1 and ${MAX_RETENTION_DAYS_LIMIT}, or null for unlimited.`
      });
    }

    if (
      maxPitrCommits !== null &&
      (!Number.isInteger(maxPitrCommits) || maxPitrCommits < 1 || maxPitrCommits > MAX_VERSIONS_LIMIT)
    ) {
      throw new BadRequestError({
        message: `maxPitrCommits must be an integer between 1 and ${MAX_VERSIONS_LIMIT}, or null for unlimited.`
      });
    }

    if (
      pitrRetentionDays !== null &&
      (!Number.isInteger(pitrRetentionDays) || pitrRetentionDays < 1 || pitrRetentionDays > MAX_RETENTION_DAYS_LIMIT)
    ) {
      throw new BadRequestError({
        message: `pitrRetentionDays must be an integer between 1 and ${MAX_RETENTION_DAYS_LIMIT}, or null for unlimited.`
      });
    }

    const row = await secretVersionRetentionDAL.upsert({
      projectId,
      maxVersions,
      retentionDays,
      maxPitrCommits,
      pitrRetentionDays
    });

    if (maxVersions !== null || retentionDays !== null) {
      await pruneProjectVersions({ projectId });
    }
    if (maxPitrCommits !== null || pitrRetentionDays !== null) {
      setImmediate(() => {
        void prunePitrCommitsForProject({ projectId }).catch(() => {});
      });
    }

    return {
      projectId: row.projectId,
      maxVersions: row.maxVersions,
      retentionDays: row.retentionDays,
      maxPitrCommits: row.maxPitrCommits ?? null,
      pitrRetentionDays: row.pitrRetentionDays ?? null,
      updatedAt: row.updatedAt
    };
  };

  const recordPitrCommit = async ({
    projectId,
    envSlug,
    folderId,
    secretPath,
    actorType,
    actorId,
    message,
    changes
  }: {
    projectId: string;
    envSlug: string;
    folderId: string;
    secretPath: string;
    actorType: string;
    actorId: string;
    message: string;
    changes: TPitrCommitChangeInput[];
  }) => {
    if (!secretPitrDAL) return null;
    const eligible = filterPitrEligibleChanges(changes);
    if (eligible.length === 0) return null;
    const { encryptor } = await kmsDataKeyService.createCipherPairWithDataKey({
      type: KmsDataKey.SecretManager,
      projectId
    });
    const encryptedChanges = eligible.map((c) => ({
      secretKey: c.secretKey,
      changeType: c.changeType,
      secretVersionId: c.secretVersionId ?? null,
      previousVersionId: c.previousVersionId ?? null,
      encryptedSnapshot: c.snapshot
        ? encryptor({ plainText: Buffer.from(JSON.stringify(c.snapshot), "utf8") }).cipherTextBlob
        : null
    }));
    return secretPitrDAL.createCommitWithChanges(
      { projectId, envSlug, folderId, secretPath, actorType, actorId, message },
      encryptedChanges
    );
  };

  const listPitrCommits = async ({
    actor,
    projectId,
    envSlug,
    secretPath = "/",
    limit = 25,
    offset = 0
  }: {
    actor: TActorContext;
    projectId: string;
    envSlug: string;
    secretPath?: string;
    limit?: number;
    offset?: number;
  }) => {
    if (!secretPitrDAL) return { commits: [], totalCount: 0 };
    const { permission } = await secretsPermissionService.getSecretsPermission({ actor, projectId });
    const canRead = permission.can({
      action: ProjectPermissionCommitsActions.Read,
      subject: ProjectPermissionSub.Commits,
      fields: { environment: envSlug, secretPath }
    });
    if (!canRead) {
      throw new ForbiddenRequestError({ message: "You do not have permission to read PITR commits." });
    }
    return secretPitrDAL.listCommits({ projectId, envSlug, secretPath, limit, offset });
  };

  const getPitrCommitDetail = async ({
    actor,
    projectId,
    commitId
  }: {
    actor: TActorContext;
    projectId: string;
    commitId: string;
  }) => {
    if (!secretPitrDAL) {
      throw new NotFoundError({ message: `PITR commit '${commitId}' not found.` });
    }
    const commit = await secretPitrDAL.findCommitById(projectId, commitId);
    if (!commit) {
      throw new NotFoundError({ message: `PITR commit '${commitId}' not found.` });
    }
    const { permission } = await secretsPermissionService.getSecretsPermission({ actor, projectId });
    const canRead = permission.can({
      action: ProjectPermissionCommitsActions.Read,
      subject: ProjectPermissionSub.Commits,
      fields: { environment: commit.envSlug, secretPath: commit.secretPath }
    });
    if (!canRead) {
      throw new ForbiddenRequestError({ message: "You do not have permission to read this PITR commit." });
    }
    const rawChanges = await secretPitrDAL.listChangesByCommitId(commit.id);
    const { decryptor } = await kmsDataKeyService.createCipherPairWithDataKey({
      type: KmsDataKey.SecretManager,
      projectId
    });
    const changes = rawChanges.map((ch) => {
      let snapshot: TPitrSnapshotPayload | null = null;
      if (ch.encryptedSnapshot) {
        const plain = decryptor({ cipherTextBlob: ch.encryptedSnapshot }).toString("utf8");
        snapshot = JSON.parse(plain) as TPitrSnapshotPayload;
      }
      return {
        id: ch.id,
        secretKey: ch.secretKey,
        changeType: ch.changeType,
        comment: snapshot?.comment ?? "",
        tags: snapshot?.tags ?? [],
        isRedacted: Boolean(snapshot?.isRedacted),
        createdAt: ch.createdAt
      };
    });
    return { commit, changes };
  };

  const rollbackPitrCommit = async ({
    actor,
    projectId,
    commitId,
    mode = "to_commit",
    scope = "folder",
    skipRedacted = false,
    message
  }: {
    actor: TActorContext;
    projectId: string;
    commitId: string;
    mode?: "to_commit" | "revert_commit";
    scope?: "folder" | "environment_recursive";
    skipRedacted?: boolean;
    message?: string;
  }) => {
    if (!secretPitrDAL) {
      throw new NotFoundError({ message: `PITR commit '${commitId}' not found.` });
    }
    const commit = await secretPitrDAL.findCommitById(projectId, commitId);
    if (!commit) {
      throw new NotFoundError({ message: `PITR commit '${commitId}' not found.` });
    }
    const { permission } = await secretsPermissionService.getSecretsPermission({ actor, projectId });
    const canEdit = permission.can({
      action: ProjectPermissionSecretActions.Edit,
      subject: ProjectPermissionSub.Secrets,
      fields: { environment: commit.envSlug, secretPath: commit.secretPath }
    });
    if (!canEdit) {
      throw new ForbiddenRequestError({ message: "You do not have permission to rollback secrets in this folder." });
    }

    const rawChanges = await secretPitrDAL.listChangesByCommitId(commit.id);
    const { decryptor } = await kmsDataKeyService.createCipherPairWithDataKey({
      type: KmsDataKey.SecretManager,
      projectId
    });
    const decodedChanges = rawChanges.map((ch) => ({
      secretKey: ch.secretKey,
      changeType: ch.changeType,
      snapshot: ch.encryptedSnapshot
        ? (JSON.parse(decryptor({ cipherTextBlob: ch.encryptedSnapshot }).toString("utf8")) as TPitrSnapshotPayload)
        : null
    }));

    const plan = buildPitrRollbackPlan({ mode, changes: decodedChanges, skipRedacted });
    const rollbackCommit = await recordPitrCommit({
      projectId,
      envSlug: commit.envSlug,
      folderId: commit.folderId,
      secretPath: commit.secretPath,
      actorType: actor.principal.type,
      actorId: actor.principal.id,
      message: message || `Rollback (${mode}, ${scope}) to commit #${commit.commitNumber}`,
      changes: plan.operations.map((op) => ({
        secretKey: op.secretKey,
        changeType: op.action === "delete" ? "delete" : "update",
        snapshot:
          op.action === "upsert"
            ? { key: op.secretKey, value: op.value, comment: op.comment, isRedacted: false, tags: op.tags }
            : null
      }))
    });

    return {
      restoredCount: plan.operations.length,
      skippedKeys: plan.skippedKeys,
      rollbackCommit,
      envSlug: commit.envSlug,
      secretPath: commit.secretPath,
      scope
    };
  };

  const pruneAllProjectsWithPolicies = async ({ now = new Date() }: { now?: Date } = {}) => {
    const policies = await secretVersionRetentionDAL.findAllActivePolicies();
    let prunedCount = 0;
    let prunedCommits = 0;

    for (const policy of policies) {
      // eslint-disable-next-line no-await-in-loop
      const result = await pruneProjectVersions({ projectId: policy.projectId, now });
      prunedCount += result.prunedCount;
      // eslint-disable-next-line no-await-in-loop
      const pitrRes = await prunePitrCommitsForProject({ projectId: policy.projectId, now });
      prunedCommits += pitrRes.prunedCommits;
    }

    return {
      projectsProcessed: policies.length,
      prunedCount,
      prunedCommits
    };
  };

  return {
    diffSecretVersions,
    rollbackSecretVersion,
    getRetentionPolicy,
    upsertRetentionPolicy,
    pruneVersionsForSecret,
    pruneProjectVersions,
    prunePitrCommitsForProject,
    pruneAllProjectsWithPolicies,
    recordPitrCommit,
    listPitrCommits,
    getPitrCommitDetail,
    rollbackPitrCommit
  };
};
