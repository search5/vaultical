import { Knex } from "knex";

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
import { TFolderCommitServiceFactory } from "@app/services/folder-commit/folder-commit-service";
import { TSecretFolderDALFactory } from "@app/services/secret-folder/secret-folder-dal";

import { assertRestoredValueWithinSizeLimit } from "./secret-size-limit-fns";
import { TSecretV2BridgeDALFactory } from "./secret-v2-bridge-dal";
import { TSecretV2BridgeServiceFactory } from "./secret-v2-bridge-service";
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
    "transaction" | "findByProjectId" | "upsert" | "findAllActivePolicies" | "findSecretIdsByProjectId"
  >;
  folderCommitService: Pick<
    TFolderCommitServiceFactory,
    | "getCommitsForFolder"
    | "getCommitAuthorsForFolder"
    | "getCommitChanges"
    | "getLatestCommit"
    | "compareFolderStates"
    | "applyFolderStateDifferences"
    | "deepRollbackFolder"
    | "revertCommitChanges"
  >;
  kmsDataKeyService: Pick<TKmsDataKeyService, "createCipherPairWithDataKey">;
  secretsPermissionService: Pick<TSecretsPermissionService, "getSecretsPermission">;
  projectPermissionService: Pick<TProjectPermissionService, "getProjectPermission">;
  emitPolicyChanged: (projectId: string, tx: Knex) => Promise<void>;
  secretService: Pick<TSecretV2BridgeServiceFactory, "updateSecret"> &
    Partial<Pick<TSecretV2BridgeServiceFactory, "createSecret" | "deleteSecret">>;
};

export type TSecretVersionCeServiceFactory = ReturnType<typeof secretVersionCeServiceFactory>;

export const secretVersionCeServiceFactory = ({
  secretDAL,
  folderDAL,
  secretVersionDAL,
  secretVersionRetentionDAL,
  folderCommitService,
  kmsDataKeyService,
  secretsPermissionService,
  projectPermissionService,
  emitPolicyChanged,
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
        updatedAt: null
      };
    }

    return {
      projectId: row.projectId,
      maxVersions: row.maxVersions,
      retentionDays: row.retentionDays,
      updatedAt: row.updatedAt
    };
  };

  const upsertRetentionPolicy = async ({
    actor,
    projectId,
    maxVersions,
    retentionDays
  }: {
    actor: TActorContext;
    projectId: string;
    maxVersions: number | null;
    retentionDays: number | null;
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

    const row = await secretVersionRetentionDAL.transaction(async (tx) => {
      const saved = await secretVersionRetentionDAL.upsert({ projectId, maxVersions, retentionDays }, tx);
      await emitPolicyChanged(projectId, tx);
      return saved;
    });

    return {
      projectId: row.projectId,
      maxVersions: row.maxVersions,
      retentionDays: row.retentionDays,
      updatedAt: row.updatedAt
    };
  };

  const $resolveFolderLocation = async (projectId: string, folderId: string) => {
    const [folderWithPath] = await folderDAL.findSecretPathByFolderIds(projectId, [folderId]);
    if (!folderWithPath) {
      throw new NotFoundError({ message: `Folder '${folderId}' not found.` });
    }
    return { envSlug: folderWithPath.environmentSlug, secretPath: folderWithPath.path };
  };

  const $serializeCommitId = <T extends { commitId?: bigint | number | string }>(commit: T) => ({
    ...commit,
    ...(commit.commitId !== undefined ? { commitId: String(commit.commitId) } : {})
  });

  const listPitrCommits = async ({
    actor,
    projectId,
    envSlug,
    secretPath = "/",
    limit = 25,
    offset = 0,
    search,
    sort = "desc",
    authorFilter
  }: {
    actor: TActorContext;
    projectId: string;
    envSlug: string;
    secretPath?: string;
    limit?: number;
    offset?: number;
    search?: string;
    sort?: "asc" | "desc";
    authorFilter?: { actorId?: string; actorType?: string };
  }) => {
    const result = await folderCommitService.getCommitsForFolder({
      actor,
      projectId,
      environment: envSlug,
      path: secretPath,
      offset,
      limit,
      search,
      sort,
      authorFilter
    });
    return { ...result, commits: result.commits.map($serializeCommitId) };
  };

  const listPitrAuthors = ({
    actor,
    projectId,
    envSlug,
    secretPath = "/"
  }: {
    actor: TActorContext;
    projectId: string;
    envSlug: string;
    secretPath?: string;
  }) =>
    folderCommitService.getCommitAuthorsForFolder({
      actor,
      projectId,
      environment: envSlug,
      path: secretPath
    });

  const getPitrCommitDetail = async ({
    actor,
    projectId,
    commitId
  }: {
    actor: TActorContext;
    projectId: string;
    commitId: string;
  }) => {
    const detail = await folderCommitService.getCommitChanges({ actor, projectId, commitId });
    return $serializeCommitId(detail);
  };

  const rollbackPitrCommit = async ({
    actor,
    projectId,
    commitId,
    mode = "to_commit",
    scope = "folder",
    message
  }: {
    actor: TActorContext;
    projectId: string;
    commitId: string;
    mode?: "to_commit" | "revert_commit";
    scope?: "folder" | "environment_recursive";
    message?: string;
  }) => {
    const commit = await folderCommitService.getCommitChanges({ actor, projectId, commitId });
    const { envSlug, secretPath } = await $resolveFolderLocation(projectId, commit.folderId);

    const { permission } = await secretsPermissionService.getSecretsPermission({ actor, projectId });
    [
      ProjectPermissionSecretActions.Create,
      ProjectPermissionSecretActions.Edit,
      ProjectPermissionSecretActions.Delete
    ].forEach((action) =>
      permission.assert({
        action,
        subject: ProjectPermissionSub.Secrets,
        fields: { environment: envSlug, secretPath }
      })
    );

    if (mode === "revert_commit") {
      const reverted = await folderCommitService.revertCommitChanges({ commitId, actor, projectId, message });
      const restoredCount = "changesReverted" in reverted ? Number(reverted.changesReverted ?? 0) : 0;
      return { restoredCount, envSlug, secretPath, scope: "folder" as const, mode };
    }

    if (scope === "environment_recursive") {
      const { affectedFolderIds } = await folderCommitService.deepRollbackFolder(
        commitId,
        commit.envId,
        actor.principal.id,
        actor.principal.type,
        projectId,
        message
      );
      return { restoredCount: affectedFolderIds.length, envSlug, secretPath, scope, mode };
    }

    const latest = await folderCommitService.getLatestCommit({ folderId: commit.folderId, actor, projectId });
    if (!latest) {
      throw new NotFoundError({ message: `No commits found for folder '${commit.folderId}'.` });
    }
    const differences = await folderCommitService.compareFolderStates({
      currentCommitId: latest.id,
      targetCommitId: commitId
    });
    const applied = await folderCommitService.applyFolderStateDifferences({
      differences,
      actorInfo: {
        actorType: actor.principal.type,
        actorId: actor.principal.id,
        message: message || `Rolled back to commit ${commitId}`
      },
      folderId: commit.folderId,
      projectId,
      reconstructNewFolders: true,
      reconstructUpToCommit: String(commit.commitId)
    });
    return { restoredCount: applied.totalChanges, envSlug, secretPath, scope, mode };
  };

  const pruneAllProjectsWithPolicies = async ({ now = new Date() }: { now?: Date } = {}) => {
    const policies = await secretVersionRetentionDAL.findAllActivePolicies();
    let prunedCount = 0;

    for (const policy of policies) {
      // eslint-disable-next-line no-await-in-loop
      const result = await pruneProjectVersions({ projectId: policy.projectId, now });
      prunedCount += result.prunedCount;
    }

    return { projectsProcessed: policies.length, prunedCount };
  };

  return {
    diffSecretVersions,
    rollbackSecretVersion,
    getRetentionPolicy,
    upsertRetentionPolicy,
    pruneVersionsForSecret,
    pruneProjectVersions,
    pruneAllProjectsWithPolicies,
    listPitrCommits,
    listPitrAuthors,
    getPitrCommitDetail,
    rollbackPitrCommit
  };
};
