import { Knex } from "knex";

import { TActorContext } from "@app/domains/lib/actor-context";
import { ActorType } from "@app/lib/auth/actor-types";

import { TSecretChangeCeBridgeService } from "./secret-change-ce-bridge-service";
import { TSecretChangeCePolicyService } from "./secret-change-ce-policy-service";
import { TSecretChangeCeRequestService } from "./secret-change-ce-request-service";
import { buildSecretChangeApprovalResponse } from "./secret-change-ce-response-fns";
import { TSecretChangeCeCommit, TSecretChangeCePolicy } from "./secret-change-ce-types";

type TDep = {
  policyService: TSecretChangeCePolicyService;
  requestService: TSecretChangeCeRequestService;
  bridgeService: TSecretChangeCeBridgeService;
};

export type TSecretChangeCeService = ReturnType<typeof secretChangeCeServiceFactory>;

export const secretChangeCeServiceFactory = ({ policyService, requestService, bridgeService }: TDep) => {
  const getSecretApprovalPolicyOfFolder = ({
    projectId,
    environment,
    secretPath
  }: {
    actor?: TActorContext;
    projectId: string;
    environment: string;
    secretPath: string;
  }) => policyService.getSecretApprovalPolicy(projectId, environment, secretPath);

  const createSecretApprovalRequestV2Bridge = async (
    {
      policy,
      folderId,
      actorId,
      commits,
      actor
    }: {
      policy: Pick<TSecretChangeCePolicy, "id">;
      folderId: string;
      actor: ActorType;
      actorId: string;
      commits: (Omit<TSecretChangeCeCommit, "op"> & { op: string })[];
    },
    tx: Knex
  ) => {
    // The approvers are told here, before the caller's transaction commits, because the caller has no later hook.
    const created = await requestService.createRequest(
      { policyId: policy.id, folderId, actorType: actor, actorId, commits: commits as TSecretChangeCeCommit[] },
      tx,
      { notifyNow: true }
    );
    return buildSecretChangeApprovalResponse({
      id: created.approvalRequestId,
      slug: created.slug,
      policyId: policy.id,
      folderId,
      actorType: actor,
      actorId,
      commits,
      commitIds: created.commitIds
    });
  };

  // Approvers are already notified when the request is created, so there is nothing left to send.
  const createSecretApprovalSideEffects: (input: unknown) => Promise<void> = () => Promise.resolve();

  return {
    ...policyService,
    getSecretApprovalPolicyOfFolder,
    generateSecretApprovalRequestV2Bridge: bridgeService.generateSecretApprovalRequestV2Bridge,
    createSecretApprovalRequestV2Bridge,
    createSecretApprovalSideEffects,
    findFolderIdsWithOpenRequests: requestService.findFolderIdsWithOpenRequests
  };
};
