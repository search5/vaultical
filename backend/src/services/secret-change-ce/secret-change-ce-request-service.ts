import { Knex } from "knex";

import { ActorType } from "@app/lib/auth/actor-types";
import { BadRequestError, NotFoundError } from "@app/lib/errors";
import { alphaNumericNanoId } from "@app/lib/nanoid";
import { TApprovalPolicyDALFactory } from "@app/services/approval-policy/approval-policy-dal";
import { TApprovalPolicyServiceFactory } from "@app/services/approval-policy/approval-policy-service";
import { TApprovalPolicy, TApprovalRequest } from "@app/services/approval-policy/approval-policy-types";
import { TIdentityDALFactory } from "@app/services/identity/identity-dal";
import { TUserDALFactory } from "@app/services/user/user-dal";

import { TSecretChangeCeRequestDALFactory } from "./secret-change-ce-request-dal";
import { SecretChangeCeOperation, TSecretChangeCeCommit } from "./secret-change-ce-types";

const MAX_COMMITS = 100;

type TDep = {
  approvalPolicyService: Pick<TApprovalPolicyServiceFactory, "createRequestFromPolicy">;
  approvalPolicyDAL: Pick<TApprovalPolicyDALFactory, "findById" | "findStepsByPolicyId">;
  secretChangeCeRequestDAL: Pick<
    TSecretChangeCeRequestDALFactory,
    "insertWithCommits" | "findFolderIdsWithOpenRequests"
  >;
  userDAL: Pick<TUserDALFactory, "findById">;
  identityDAL: Pick<TIdentityDALFactory, "findById">;
};

export type TSecretChangeCeRequestService = ReturnType<typeof secretChangeCeRequestServiceFactory>;

const assertValidCommits = (commits: TSecretChangeCeCommit[]) => {
  if (!commits.length) throw new BadRequestError({ message: "A secret change request needs at least one change" });
  if (commits.length > MAX_COMMITS) {
    throw new BadRequestError({ message: `A secret change request can hold at most ${MAX_COMMITS} changes` });
  }
  commits.forEach((commit) => {
    if (commit.op === SecretChangeCeOperation.Create) return;
    if (!commit.secretId || !commit.secretVersion) {
      throw new BadRequestError({
        message: `The ${commit.op} of secret '${commit.key}' needs its secretId and secretVersion`
      });
    }
  });
};

export const secretChangeCeRequestServiceFactory = ({
  approvalPolicyService,
  approvalPolicyDAL,
  secretChangeCeRequestDAL,
  userDAL,
  identityDAL
}: TDep) => {
  const $resolveRequester = async (actorType: ActorType, actorId: string) => {
    if (actorType === ActorType.USER) {
      const user = await userDAL.findById(actorId);
      if (!user) throw new NotFoundError({ message: "Requester not found" });
      return {
        requesterUserId: user.id,
        machineIdentityId: undefined,
        requesterName: [user.firstName, user.lastName].filter(Boolean).join(" ") || user.username,
        requesterEmail: user.email ?? user.username
      };
    }
    if (actorType === ActorType.IDENTITY) {
      const identity = await identityDAL.findById(actorId);
      if (!identity) throw new NotFoundError({ message: "Machine identity not found" });
      return {
        requesterUserId: undefined,
        machineIdentityId: identity.id,
        requesterName: identity.name,
        requesterEmail: ""
      };
    }
    throw new BadRequestError({ message: "Only users and machine identities can request secret changes" });
  };

  const createRequest = async (
    {
      policyId,
      folderId,
      actorType,
      actorId,
      commits,
      commitMessage
    }: {
      policyId: string;
      folderId: string;
      actorType: ActorType;
      actorId: string;
      commits: TSecretChangeCeCommit[];
      commitMessage?: string | null;
    },
    tx: Knex,
    { notifyNow = false }: { notifyNow?: boolean } = {}
  ) => {
    assertValidCommits(commits);

    const policy = await approvalPolicyDAL.findById(policyId, tx);
    if (!policy) throw new NotFoundError({ message: `Secret change policy '${policyId}' not found` });
    const steps = await approvalPolicyDAL.findStepsByPolicyId(policyId, tx);
    const requester = await $resolveRequester(actorType, actorId);

    // The policy row carries the stored constraints, which the generic request flow only passes along.
    const { request, notifyApprovers } = await approvalPolicyService.createRequestFromPolicy({
      projectId: policy.projectId as string,
      organizationId: policy.organizationId,
      policy: { ...policy, steps } as unknown as TApprovalPolicy,
      // The changes live in secret_change_requests and its commits, not in the request data.
      requestData: {} as TApprovalRequest["requestData"]["requestData"],
      justification: null,
      expiresAt: null,
      ...requester,
      deferApproverNotification: !notifyNow,
      tx
    });

    const secretChange = await secretChangeCeRequestDAL.insertWithCommits(
      { approvalRequestId: request.id, folderId, slug: alphaNumericNanoId(), commitMessage, commits },
      tx
    );

    return {
      approvalRequestId: request.id,
      secretChangeId: secretChange.id,
      slug: secretChange.slug,
      commitIds: secretChange.commitIds,
      notifyApprovers
    };
  };

  const findFolderIdsWithOpenRequests = (folderIds: string[], tx?: Knex) =>
    secretChangeCeRequestDAL.findFolderIdsWithOpenRequests(folderIds, tx);

  return { createRequest, findFolderIdsWithOpenRequests };
};
