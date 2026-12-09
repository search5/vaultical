import { KmsDataKey, TKmsDataKeyService } from "@app/domains/platform/kms-core/ce/module";
import {
  OrgPermissionActions,
  OrgPermissionSubjects,
  TOrgPermissionService
} from "@app/domains/platform/organizations/ce/module";
import {
  ProjectPermissionActions,
  ProjectPermissionSub,
  TProjectPermissionService
} from "@app/domains/platform/projects/ce/module";
import { TActorContext } from "@app/domains/lib/actor-context";
import { BadRequestError, NotFoundError } from "@app/lib/errors";
import { ms } from "@app/lib/ms";

import { TAccessApprovalCeDALFactory } from "./access-approval-ce-dal";
import {
  assertRequestReviewable,
  evaluateApprovalReview,
  matchMostSpecificApprovalPolicy,
  TCeApprovalDecision,
  TCeApprovalEnforcementLevel,
  TCeApprovalPolicyType,
  TCeApprovalRequestStatus
} from "./access-approval-ce-fns";

type TAccessApprovalCeServiceDeps = {
  accessApprovalCeDAL: TAccessApprovalCeDALFactory;
  orgPermissionService: Pick<TOrgPermissionService, "getOrgPermission">;
  projectPermissionService: Pick<TProjectPermissionService, "getProjectPermission">;
  kmsDataKeyService: Pick<TKmsDataKeyService, "createCipherPairWithDataKey">;
};

export type TAccessApprovalCeServiceFactory = ReturnType<typeof accessApprovalCeServiceFactory>;

export const accessApprovalCeServiceFactory = ({
  accessApprovalCeDAL,
  orgPermissionService,
  projectPermissionService,
  kmsDataKeyService
}: TAccessApprovalCeServiceDeps) => {
  const listPolicies = async (actor: TActorContext, projectId: string) => {
    const permission = await projectPermissionService.getProjectPermission({ actor, projectId });
    permission.assert({ action: ProjectPermissionActions.Read, subject: ProjectPermissionSub.Settings });
    return accessApprovalCeDAL.listPolicies(projectId);
  };

  const createPolicy = async (
    actor: TActorContext,
    projectId: string,
    input: {
      name: string;
      policyType: TCeApprovalPolicyType;
      envSlug: string;
      secretPath?: string;
      approverUserIds: string[];
      approverGroupIds?: string[];
      approvalsRequired?: number;
      allowSelfApproval?: boolean;
      enforcementLevel?: TCeApprovalEnforcementLevel;
      bypassForMachineIdentities?: boolean;
      isActive?: boolean;
    }
  ) => {
    const permission = await projectPermissionService.getProjectPermission({ actor, projectId });
    permission.assert({ action: ProjectPermissionActions.Edit, subject: ProjectPermissionSub.Settings });
    const required = input.approvalsRequired ?? 1;
    if (required < 1) {
      throw new BadRequestError({ message: "approvalsRequired must be at least 1." });
    }
    return accessApprovalCeDAL.createPolicy({
      projectId,
      name: input.name.trim(),
      policyType: input.policyType,
      envSlug: input.envSlug.trim(),
      secretPath: input.secretPath?.trim() || "/",
      approverUserIds: input.approverUserIds,
      approverGroupIds: input.approverGroupIds ?? [],
      approvalsRequired: required,
      allowSelfApproval: input.allowSelfApproval ?? false,
      enforcementLevel: input.enforcementLevel ?? "hard",
      bypassForMachineIdentities: input.bypassForMachineIdentities ?? false,
      isActive: input.isActive ?? true
    });
  };

  const updatePolicy = async (
    actor: TActorContext,
    projectId: string,
    policyId: string,
    input: Partial<{
      name: string;
      envSlug: string;
      secretPath: string;
      approverUserIds: string[];
      approverGroupIds: string[];
      approvalsRequired: number;
      allowSelfApproval: boolean;
      enforcementLevel: TCeApprovalEnforcementLevel;
      bypassForMachineIdentities: boolean;
      isActive: boolean;
    }>
  ) => {
    const permission = await projectPermissionService.getProjectPermission({ actor, projectId });
    permission.assert({ action: ProjectPermissionActions.Edit, subject: ProjectPermissionSub.Settings });
    const updated = await accessApprovalCeDAL.updatePolicy(projectId, policyId, input);
    if (!updated) throw new NotFoundError({ message: `Approval policy '${policyId}' not found.` });
    return updated;
  };

  const deletePolicy = async (actor: TActorContext, projectId: string, policyId: string) => {
    const permission = await projectPermissionService.getProjectPermission({ actor, projectId });
    permission.assert({ action: ProjectPermissionActions.Edit, subject: ProjectPermissionSub.Settings });
    const deleted = await accessApprovalCeDAL.deletePolicy(projectId, policyId);
    if (!deleted) throw new NotFoundError({ message: `Approval policy '${policyId}' not found.` });
    return { deleted: true };
  };

  const listRequests = async (
    actor: TActorContext,
    projectId: string,
    filter?: { status?: TCeApprovalRequestStatus; requestType?: TCeApprovalPolicyType }
  ) => {
    await projectPermissionService.getProjectPermission({ actor, projectId });
    const requests = await accessApprovalCeDAL.listRequests(projectId, filter);
    return requests.map(({ encryptedCommits: _ignored, ...pub }) => pub);
  };

  const createRequest = async (
    actor: TActorContext,
    projectId: string,
    input: {
      policyId: string;
      justification?: string;
      isTemporary?: boolean;
      ttlMinutes?: number | null;
      commits?: Array<Record<string, unknown>>;
    }
  ) => {
    await projectPermissionService.getProjectPermission({ actor, projectId });
    const policy = await accessApprovalCeDAL.findPolicyById(projectId, input.policyId);
    if (!policy || !policy.isActive) {
      throw new NotFoundError({ message: `Active approval policy '${input.policyId}' not found.` });
    }
    const ttlMinutes = input.ttlMinutes ?? 60;
    const expiresAt = ttlMinutes ? new Date(Date.now() + ttlMinutes * 60_000) : null;
    let encryptedCommits: Buffer | null = null;
    if (input.commits && input.commits.length > 0) {
      const { encryptor } = await kmsDataKeyService.createCipherPairWithDataKey({
        type: KmsDataKey.Organization,
        orgId: actor.org.id
      });
      encryptedCommits = encryptor({
        plainText: Buffer.from(JSON.stringify(input.commits), "utf8")
      }).cipherTextBlob;
    }
    const requesterType = actor.principal.type === "identity" ? "identity" : "user";
    const row = await accessApprovalCeDAL.createRequest({
      projectId,
      policyId: policy.id,
      requestType: policy.policyType,
      requesterType,
      requesterId: actor.principal.id,
      status: "open",
      justification: input.justification?.trim() ?? "",
      isTemporary: input.isTemporary ?? true,
      ttlMinutes,
      expiresAt,
      encryptedCommits
    });
    const { encryptedCommits: _ignored, ...pub } = row;
    return pub;
  };

  const reviewRequest = async (
    actor: TActorContext,
    projectId: string,
    requestId: string,
    input: { decision: TCeApprovalDecision; comment?: string }
  ) => {
    await projectPermissionService.getProjectPermission({ actor, projectId });
    const request = await accessApprovalCeDAL.findRequestById(projectId, requestId);
    if (!request) {
      throw new NotFoundError({ message: `Approval request '${requestId}' not found.` });
    }
    assertRequestReviewable(request.status, request.expiresAt);
    const policy = await accessApprovalCeDAL.findPolicyById(projectId, request.policyId);
    if (!policy) {
      throw new NotFoundError({ message: `Approval policy '${request.policyId}' not found.` });
    }
    const existingReviews = await accessApprovalCeDAL.listReviews(request.id);
    const { nextStatus } = evaluateApprovalReview({
      policy,
      requesterId: request.requesterId,
      reviewerUserId: actor.principal.id,
      existingReviews,
      decision: input.decision
    });

    const review = await accessApprovalCeDAL.createReview({
      requestId: request.id,
      reviewerUserId: actor.principal.id,
      decision: input.decision,
      comment: input.comment ?? null
    });

    const updated = await accessApprovalCeDAL.updateRequestStatus(projectId, request.id, {
      status: nextStatus
    });

    let grant = null;
    if (nextStatus === "approved" && request.requestType === "secret_access") {
      const grantTtlMin = request.ttlMinutes ?? 60;
      grant = await accessApprovalCeDAL.createGrant({
        projectId,
        requestId: request.id,
        granteeType: request.requesterType,
        granteeId: request.requesterId,
        envSlug: policy.envSlug,
        secretPath: policy.secretPath,
        actions: ["readValue", "describeSecret"],
        expiresAt: new Date(Date.now() + grantTtlMin * 60_000)
      });
    }

    return {
      review,
      status: updated?.status ?? nextStatus,
      grant
    };
  };

  const mergeRequest = async (actor: TActorContext, projectId: string, requestId: string) => {
    await projectPermissionService.getProjectPermission({ actor, projectId });
    const request = await accessApprovalCeDAL.findRequestById(projectId, requestId);
    if (!request) {
      throw new NotFoundError({ message: `Approval request '${requestId}' not found.` });
    }
    if (request.requestType !== "secret_change") {
      throw new BadRequestError({ message: "Only secret_change requests can be merged." });
    }
    if (request.status !== "approved") {
      throw new BadRequestError({
        message: `Approval request must be 'approved' before merge (current: '${request.status}').`
      });
    }
    const updated = await accessApprovalCeDAL.updateRequestStatus(projectId, request.id, {
      status: "merged",
      mergedAt: new Date(),
      mergedByUserId: actor.principal.id
    });
    return {
      id: request.id,
      status: updated?.status ?? "merged",
      mergedAt: updated?.mergedAt ?? new Date()
    };
  };

  const listGrants = async (actor: TActorContext, projectId: string) => {
    await projectPermissionService.getProjectPermission({ actor, projectId });
    return accessApprovalCeDAL.listGrants(projectId);
  };

  const revokeGrant = async (actor: TActorContext, projectId: string, grantId: string) => {
    const permission = await projectPermissionService.getProjectPermission({ actor, projectId });
    permission.assert({ action: ProjectPermissionActions.Edit, subject: ProjectPermissionSub.Settings });
    const revoked = await accessApprovalCeDAL.revokeGrant(projectId, grantId);
    if (!revoked) throw new NotFoundError({ message: `Access grant '${grantId}' not found.` });
    return { revoked: true };
  };

  const checkChangePolicyEnforcement = async ({
    projectId,
    envSlug,
    secretPath,
    actorType
  }: {
    projectId: string;
    envSlug: string;
    secretPath: string;
    actorType: "user" | "identity";
  }) => {
    const policies = await accessApprovalCeDAL.listPolicies(projectId);
    return matchMostSpecificApprovalPolicy({
      policies,
      policyType: "secret_change",
      envSlug,
      secretPath,
      actorType
    });
  };

  const listOrgAdditionalPrivileges = async (actor: TActorContext) => {
    const permission = await orgPermissionService.getOrgPermission({ actor });
    permission.assert({ action: OrgPermissionActions.Read, subject: OrgPermissionSubjects.Member });
    return accessApprovalCeDAL.listOrgAdditionalPrivileges(actor.org.id);
  };

  const createOrgAdditionalPrivilege = async (
    actor: TActorContext,
    input: {
      actorType: "user" | "identity";
      actorId: string;
      slug: string;
      permissions: unknown[];
      isTemporary?: boolean;
      temporaryRange?: string | null;
    }
  ) => {
    const permission = await orgPermissionService.getOrgPermission({ actor });
    permission.assert({ action: OrgPermissionActions.Edit, subject: OrgPermissionSubjects.Member });
    let endTime: Date | null = null;
    if (input.isTemporary && input.temporaryRange) {
      const durationMs = ms(input.temporaryRange);
      if (!durationMs || durationMs <= 0) {
        throw new BadRequestError({ message: "Invalid temporaryRange format (e.g. '1h', '7d')." });
      }
      endTime = new Date(Date.now() + durationMs);
    }
    return accessApprovalCeDAL.createOrgAdditionalPrivilege({
      orgId: actor.org.id,
      actorType: input.actorType,
      actorId: input.actorId,
      slug: input.slug.trim(),
      permissions: input.permissions,
      isTemporary: Boolean(input.isTemporary),
      temporaryRange: input.isTemporary ? (input.temporaryRange ?? null) : null,
      temporaryAccessEndTime: endTime
    });
  };

  const deleteOrgAdditionalPrivilege = async (actor: TActorContext, id: string) => {
    const permission = await orgPermissionService.getOrgPermission({ actor });
    permission.assert({ action: OrgPermissionActions.Edit, subject: OrgPermissionSubjects.Member });
    const deleted = await accessApprovalCeDAL.deleteOrgAdditionalPrivilege(actor.org.id, id);
    if (!deleted) {
      throw new NotFoundError({ message: `Organization additional privilege '${id}' not found.` });
    }
    return { deleted: true };
  };

  const runApprovalExpirySweep = async () => {
    const expiredRequests = await accessApprovalCeDAL.expireOpenRequests();
    return { expiredRequests };
  };

  const runTempAccessExpirySweep = async () =>
    accessApprovalCeDAL.cleanupExpiredGrantsAndOrgPrivileges();

  return {
    listPolicies,
    createPolicy,
    updatePolicy,
    deletePolicy,
    listRequests,
    createRequest,
    reviewRequest,
    mergeRequest,
    listGrants,
    revokeGrant,
    checkChangePolicyEnforcement,
    listOrgAdditionalPrivileges,
    createOrgAdditionalPrivilege,
    deleteOrgAdditionalPrivilege,
    runApprovalExpirySweep,
    runTempAccessExpirySweep
  };
};
