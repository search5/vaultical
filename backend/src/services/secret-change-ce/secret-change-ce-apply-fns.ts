import { Knex } from "knex";

import { SecretType } from "@app/db/schemas";
import { TKmsDataKeyService } from "@app/domains/platform/kms-core/ce/module";
import { NotFoundError } from "@app/lib/errors";
import { TEventEmitter } from "@app/lib/knex/event-emitter";
import { TFolderCommitServiceFactory } from "@app/services/folder-commit/folder-commit-service";
import { TResourceMetadataDALFactory } from "@app/services/resource-metadata/resource-metadata-dal";
import { TSecretFolderDALFactory } from "@app/services/secret-folder/secret-folder-dal";
import { TSecretTagDALFactory } from "@app/services/secret-tag/secret-tag-dal";
import { getAllSecretReferences } from "@app/services/secret-v2-bridge/secret-reference-fns";
import { startDeferredFolderSizeCheck } from "@app/services/secret-v2-bridge/secret-size-limit-fns";
import { TSecretV2BridgeDALFactory } from "@app/services/secret-v2-bridge/secret-v2-bridge-dal";
import {
  fnSecretBulkDelete,
  fnSecretBulkInsert,
  fnSecretBulkUpdate
} from "@app/services/secret-v2-bridge/secret-v2-bridge-fns";
import { TSecretVersionV2DALFactory } from "@app/services/secret-v2-bridge/secret-version-dal";
import { TSecretVersionV2TagDALFactory } from "@app/services/secret-v2-bridge/secret-version-tag-dal";
import { prepareSecretWriteCiphers } from "@app/services/secret-v2-bridge/secret-write-cipher-fns";
import { TSecretQueueFactory } from "@app/services/secret/secret-queue";

import { TStoredSecretChangeCeCommit } from "./secret-change-ce-merge-service";
import { SecretChangeCeOperation } from "./secret-change-ce-types";

type TDep = {
  kmsDataKeyService: TKmsDataKeyService;
  folderDAL: Pick<TSecretFolderDALFactory, "findSecretPathByFolderIds">;
  secretDAL: Pick<
    TSecretV2BridgeDALFactory,
    "insertMany" | "upsertSecretReferences" | "find" | "sumSecretBytesInFolder" | "bulkUpdate" | "deleteMany"
  >;
  secretVersionDAL: Pick<TSecretVersionV2DALFactory, "insertMany" | "findLatestVersionMany">;
  secretTagDAL: TSecretTagDALFactory;
  secretVersionTagDAL: Pick<TSecretVersionV2TagDALFactory, "insertMany">;
  resourceMetadataDAL: Pick<TResourceMetadataDALFactory, "insertMany" | "delete">;
  folderCommitService: Pick<TFolderCommitServiceFactory, "createCommit">;
  secretQueueService: Pick<TSecretQueueFactory, "removeSecretReminder">;
  eventEmitter: TEventEmitter;
};

export const secretChangeCeApplyCommitsFactory = (dep: TDep) => {
  const { kmsDataKeyService, folderDAL, secretDAL } = dep;

  return async ({
    folderId,
    projectId,
    orgId,
    commits,
    actor,
    tx
  }: {
    folderId: string;
    projectId: string;
    orgId: string;
    commits: TStoredSecretChangeCeCommit[];
    actor: { type: string; id: string };
    tx: Knex;
  }) => {
    const [folder] = await folderDAL.findSecretPathByFolderIds(projectId, [folderId], tx);
    if (!folder) throw new NotFoundError({ message: "The folder of this request no longer exists" });
    const eventScope = { projectId, environment: folder.environmentSlug, secretPath: folder.path };
    const actorRef = { type: actor.type, actorId: actor.id };

    const { secretManager, blindIndexer } = await prepareSecretWriteCiphers({
      kmsDataKeyService,
      projectId,
      orgId,
      tx
    });
    const decryptValue = (blob?: Buffer | null) =>
      blob ? secretManager.decryptor({ cipherTextBlob: blob }).toString() : undefined;

    const checkFolderSize = await startDeferredFolderSizeCheck(
      () => secretDAL.sumSecretBytesInFolder(folderId, tx),
      eventScope
    );

    const valueFields = async (commit: TStoredSecretChangeCeCommit) => {
      const value = decryptValue(commit.encryptedValue as Buffer | undefined);
      return {
        references: value ? getAllSecretReferences(value).nestedReferences : [],
        blindIndexes: await (value ? blindIndexer.generateBlindIndexes(Buffer.from(value)) : null)
      };
    };

    const toSecretMetadata = (commit: TStoredSecretChangeCeCommit) =>
      (commit.secretMetadata as { key: string; value?: string; encryptedValue?: Buffer }[] | null | undefined) ??
      undefined;

    const creates = commits.filter((commit) => commit.op === SecretChangeCeOperation.Create);
    const updates = commits.filter((commit) => commit.op === SecretChangeCeOperation.Update);
    const deletes = commits.filter((commit) => commit.op === SecretChangeCeOperation.Delete);

    const shared = {
      folderId,
      orgId,
      tx,
      eventScope,
      actor: actorRef,
      eventEmitter: dep.eventEmitter,
      resourceMetadataDAL: dep.resourceMetadataDAL,
      folderCommitService: dep.folderCommitService,
      secretVersionDAL: dep.secretVersionDAL,
      secretTagDAL: dep.secretTagDAL,
      secretVersionTagDAL: dep.secretVersionTagDAL,
      secretDAL,
      deferFolderSizeCheck: true
    };

    if (creates.length) {
      await fnSecretBulkInsert({
        ...shared,
        inputSecrets: await Promise.all(
          creates.map(async (commit) => ({
            type: SecretType.Shared,
            key: commit.key,
            encryptedValue: commit.encryptedValue as Buffer | undefined,
            encryptedComment: commit.encryptedComment as Buffer | undefined,
            skipMultilineEncoding: commit.skipMultilineEncoding as boolean | undefined,
            reminderNote: commit.reminderNote as string | undefined,
            reminderRepeatDays: commit.reminderRepeatDays as number | undefined,
            secretMetadata: toSecretMetadata(commit),
            tagIds: commit.tagIds,
            ...(await valueFields(commit))
          }))
        )
      });
    }

    if (updates.length) {
      await fnSecretBulkUpdate({
        ...shared,
        inputSecrets: await Promise.all(
          updates.map(async (commit) => ({
            filter: { folderId, id: commit.secretId as string },
            data: {
              key: commit.key,
              encryptedComment: commit.encryptedComment as Buffer | undefined,
              skipMultilineEncoding: commit.skipMultilineEncoding as boolean | undefined,
              secretMetadata: toSecretMetadata(commit),
              tags: commit.tagIds,
              ...(commit.encryptedValue
                ? { encryptedValue: commit.encryptedValue as Buffer, ...(await valueFields(commit)) }
                : { encryptedValue: undefined, references: undefined })
            }
          }))
        )
      });
    }

    if (deletes.length) {
      await fnSecretBulkDelete({
        folderId,
        projectId,
        tx,
        actorId: actor.id,
        actorType: actor.type,
        eventScope,
        eventEmitter: dep.eventEmitter,
        secretDAL,
        secretQueueService: dep.secretQueueService,
        folderCommitService: dep.folderCommitService,
        secretVersionDAL: dep.secretVersionDAL,
        inputSecrets: deletes.map((commit) => ({ type: SecretType.Shared, secretKey: commit.key }))
      });
    }

    await checkFolderSize();
  };
};
