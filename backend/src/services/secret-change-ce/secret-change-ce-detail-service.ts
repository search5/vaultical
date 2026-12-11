import { NotFoundError } from "@app/lib/errors";
import { TApprovalActorContext } from "@app/services/approval-policy/approval-policy-types";
import { TApprovalRequestDALFactory } from "@app/services/approval-policy/approval-request-dal";

import { TSecretChangeCeRequestDALFactory } from "./secret-change-ce-request-dal";

type TDep = {
  approvalRequestDAL: Pick<TApprovalRequestDALFactory, "findById">;
  secretChangeCeRequestDAL: Pick<TSecretChangeCeRequestDALFactory, "findDetailByApprovalRequestId">;
  assertCanRead: (args: { actor: TApprovalActorContext; projectId: string }) => Promise<void>;
};

export type TSecretChangeCeDetailService = ReturnType<typeof secretChangeCeDetailServiceFactory>;

export const secretChangeCeDetailServiceFactory = ({
  approvalRequestDAL,
  secretChangeCeRequestDAL,
  assertCanRead
}: TDep) => {
  const getDetail = async ({ requestId, actor }: { requestId: string; actor: TApprovalActorContext }) => {
    const request = await approvalRequestDAL.findById(requestId);
    if (!request) throw new NotFoundError({ message: "Secret change request not found" });
    await assertCanRead({ actor, projectId: request.projectId });

    const detail = await secretChangeCeRequestDAL.findDetailByApprovalRequestId(requestId);
    if (!detail) throw new NotFoundError({ message: "Secret change request not found" });

    return {
      slug: detail.slug,
      hasMerged: detail.hasMerged,
      commitMessage: detail.commitMessage,
      folderId: detail.folderId,
      commits: detail.commits.map((commit) => ({
        id: commit.id,
        op: commit.op,
        key: commit.key,
        secretId: commit.secretId,
        tagIds: commit.tagIds,
        hasValue: Boolean(commit.encryptedValue),
        hasComment: Boolean(commit.encryptedComment)
      }))
    };
  };

  return { getDetail };
};
