import { Knex } from "knex";

import { TDbClient } from "@app/db";
import { TableName } from "@app/db/schemas";
import { DatabaseError } from "@app/lib/errors";
import { ormify } from "@app/lib/knex";
import { ApprovalRequestStatus } from "@app/services/approval-policy/approval-policy-enums";

import { SecretChangeCeOperation, TSecretChangeCeCommit } from "./secret-change-ce-types";

export type TSecretChangeCeRequestDALFactory = ReturnType<typeof secretChangeCeRequestDALFactory>;

const OPEN_STATUSES = [ApprovalRequestStatus.Pending, ApprovalRequestStatus.Approved];

export const secretChangeCeRequestDALFactory = (db: TDbClient) => {
  const orm = ormify(db, TableName.SecretChangeRequests);

  const insertWithCommits = async (
    {
      approvalRequestId,
      folderId,
      slug,
      commitMessage,
      commits
    }: {
      approvalRequestId: string;
      folderId: string;
      slug: string;
      commitMessage?: string | null;
      commits: TSecretChangeCeCommit[];
    },
    tx: Knex
  ) => {
    try {
      const secretChange = await orm.create(
        { approvalRequestId, folderId, slug, commitMessage: commitMessage ?? null },
        tx
      );

      const rows = await tx(TableName.SecretApprovalRequestSecretV2)
        .insert(
          commits.map((commit) => ({
            secretChangeId: secretChange.id,
            op: commit.op,
            key: commit.key,
            secretId: commit.secretId,
            secretVersion: commit.op === SecretChangeCeOperation.Create ? undefined : commit.secretVersion,
            encryptedValue: commit.encryptedValue,
            encryptedComment: commit.encryptedComment,
            skipMultilineEncoding: commit.skipMultilineEncoding,
            reminderNote: commit.reminderNote,
            reminderRepeatDays: commit.reminderRepeatDays,
            metadata: commit.metadata === undefined ? undefined : JSON.stringify(commit.metadata),
            secretMetadata: commit.secretMetadata === undefined ? undefined : JSON.stringify(commit.secretMetadata),
            internalMetadata:
              commit.internalMetadata === undefined ? undefined : JSON.stringify(commit.internalMetadata)
          }))
        )
        .returning(["id", "key"]);

      const tagRows = commits.flatMap((commit, index) =>
        (commit.tagIds ?? []).map((tagId) => ({ secretId: rows[index].id, tagId }))
      );
      if (tagRows.length) await tx(TableName.SecretApprovalRequestSecretTagV2).insert(tagRows);

      return { ...secretChange, commitIds: rows.map(({ id }) => id) };
    } catch (error) {
      throw new DatabaseError({ error, name: "Create secret change request with commits" });
    }
  };

  const findFolderIdsWithOpenRequests = async (folderIds: string[], tx?: Knex) => {
    if (!folderIds.length) return [];
    try {
      const rows = await (tx || db.replicaNode())(TableName.SecretChangeRequests)
        .join(
          TableName.ApprovalRequests,
          `${TableName.ApprovalRequests}.id`,
          `${TableName.SecretChangeRequests}.approvalRequestId`
        )
        .whereIn(`${TableName.SecretChangeRequests}.folderId`, folderIds)
        .where(`${TableName.SecretChangeRequests}.hasMerged`, false)
        .whereIn(`${TableName.ApprovalRequests}.status`, [...OPEN_STATUSES, ApprovalRequestStatus.Open])
        .distinct(`${TableName.SecretChangeRequests}.folderId`);
      return rows.map((row) => row.folderId as string);
    } catch (error) {
      throw new DatabaseError({ error, name: "Find folders with open secret change requests" });
    }
  };

  const findByApprovalRequestId = async (approvalRequestId: string, tx: Knex) =>
    (await tx(TableName.SecretChangeRequests).where({ approvalRequestId }).forUpdate().first()) ?? null;

  const findCommits = async (secretChangeId: string, tx: Knex) => {
    try {
      const rows = await tx(TableName.SecretApprovalRequestSecretV2)
        .where({ secretChangeId })
        .orderBy("createdAt", "asc")
        .orderBy("id", "asc");
      const tagRows = rows.length
        ? await tx(TableName.SecretApprovalRequestSecretTagV2).whereIn(
            "secretId",
            rows.map(({ id }) => id)
          )
        : [];
      return rows.map((row) => ({
        ...row,
        tagIds: tagRows.filter((tag) => tag.secretId === row.id).map((tag) => tag.tagId)
      }));
    } catch (error) {
      throw new DatabaseError({ error, name: "Find secret change commits" });
    }
  };

  const findDetailByApprovalRequestId = async (approvalRequestId: string) => {
    try {
      const replica = db.replicaNode();
      const extension = await replica(TableName.SecretChangeRequests).where({ approvalRequestId }).first();
      if (!extension) return null;
      return { ...extension, commits: await findCommits(extension.id, replica) };
    } catch (error) {
      throw new DatabaseError({ error, name: "Find secret change request detail" });
    }
  };

  return {
    ...orm,
    insertWithCommits,
    findFolderIdsWithOpenRequests,
    findByApprovalRequestId,
    findCommits,
    findDetailByApprovalRequestId
  };
};
