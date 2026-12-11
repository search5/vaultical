import { Knex } from "knex";

import { BadRequestError, NotFoundError } from "@app/lib/errors";
import { ApprovalRequestStatus } from "@app/services/approval-policy/approval-policy-enums";
import { TApprovalActorContext } from "@app/services/approval-policy/approval-policy-types";
import { TApprovalRequestDALFactory } from "@app/services/approval-policy/approval-request-dal";
import { TSecretVersionV2DALFactory } from "@app/services/secret-v2-bridge/secret-version-dal";

import { TSecretChangeCeRequestDALFactory } from "./secret-change-ce-request-dal";
import { SecretChangeCeOperation } from "./secret-change-ce-types";

export type TStoredSecretChangeCeCommit = {
  id: string;
  op: string;
  key: string;
  secretId?: string | null;
  secretVersion?: string | null;
  tagIds: string[];
  [column: string]: unknown;
};

type TDep = {
  approvalRequestDAL: Pick<TApprovalRequestDALFactory, "findByIdForUpdate">;
  secretChangeCeRequestDAL: Pick<
    TSecretChangeCeRequestDALFactory,
    "findByApprovalRequestId" | "findCommits" | "updateById"
  >;
  secretVersionDAL: Pick<TSecretVersionV2DALFactory, "findLatestVersionMany">;
  applyCommits: (args: {
    folderId: string;
    projectId: string;
    orgId: string;
    commits: TStoredSecretChangeCeCommit[];
    actor: TApprovalActorContext;
    tx: Knex;
  }) => Promise<void>;
  transaction: <T>(fn: (tx: Knex) => Promise<T>) => Promise<T>;
  assertCanMerge: (args: {
    actor: TApprovalActorContext;
    projectId: string;
    requesterUserId?: string | null;
  }) => Promise<void>;
};

export type TSecretChangeCeMergeService = ReturnType<typeof secretChangeCeMergeServiceFactory>;

export const secretChangeCeMergeServiceFactory = ({
  approvalRequestDAL,
  secretChangeCeRequestDAL,
  secretVersionDAL,
  applyCommits,
  assertCanMerge,
  transaction
}: TDep) => {
  const merge = async ({ requestId, actor }: { requestId: string; actor: TApprovalActorContext }, tx: Knex) => {
    const request = await approvalRequestDAL.findByIdForUpdate(requestId, tx);
    if (!request) throw new NotFoundError({ message: "Secret change request not found" });

    await assertCanMerge({ actor, projectId: request.projectId, requesterUserId: request.requesterId });

    const secretChange = await secretChangeCeRequestDAL.findByApprovalRequestId(requestId, tx);
    if (!secretChange) throw new NotFoundError({ message: "Secret change request not found" });
    if (secretChange.hasMerged) throw new BadRequestError({ message: "This request has already been merged" });
    if (request.status !== ApprovalRequestStatus.Approved) {
      throw new BadRequestError({ message: "Only an approved request can be merged" });
    }

    const commits = (await secretChangeCeRequestDAL.findCommits(secretChange.id, tx)) as TStoredSecretChangeCeCommit[];

    const secretIds = commits
      .filter((commit) => commit.op !== SecretChangeCeOperation.Create && commit.secretId)
      .map((commit) => commit.secretId as string);
    const latest = secretIds.length
      ? await secretVersionDAL.findLatestVersionMany(secretChange.folderId, secretIds, tx)
      : {};

    const conflicts = commits
      .filter((commit) => commit.op !== SecretChangeCeOperation.Create)
      .filter((commit) => latest[commit.secretId as string]?.id !== commit.secretVersion)
      .map((commit) => ({ key: commit.key, op: commit.op, reason: "changed" }));

    if (conflicts.length) {
      await secretChangeCeRequestDAL.updateById(secretChange.id, { conflicts }, tx);
      throw new BadRequestError({
        message: `These secrets changed since the request was made: ${conflicts.map(({ key }) => key).join(", ")}. Close this request and open a new one.`
      });
    }

    await applyCommits({
      folderId: secretChange.folderId,
      projectId: request.projectId,
      orgId: request.organizationId,
      commits,
      actor,
      tx
    });

    await secretChangeCeRequestDAL.updateById(
      secretChange.id,
      { hasMerged: true, statusChangedByUserId: actor.id, conflicts: null },
      tx
    );

    return {
      secretChangeId: secretChange.id,
      folderId: secretChange.folderId,
      slug: secretChange.slug,
      projectId: request.projectId
    };
  };

  return { merge, transaction };
};
