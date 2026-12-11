import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";

import { apiRequest } from "@app/config/request";

export type TSecretApprovalCeKind = "secret-access" | "ce-secret-change";

const KIND_PATH: Record<TSecretApprovalCeKind, string> = {
  "secret-access": "secret-access",
  "ce-secret-change": "secret-change"
};

export type TSecretApprovalCePolicy = {
  id: string;
  name: string;
  type: TSecretApprovalCeKind;
  enforcementLevel: "hard" | "soft";
  environments: { id: string; slug: string; name: string }[] | string[];
  steps: { requiredApprovals: number; approvers: { type: "user" | "group"; id: string }[] }[];
  constraints: { version: number; constraints: { allowedSelfApprovals: boolean } };
};

export type TSecretApprovalCeRequest = {
  id: string;
  type: TSecretApprovalCeKind;
  status: "pending" | "approved" | "rejected" | "expired" | "cancelled";
  requesterName: string;
  requesterEmail: string;
  justification?: string | null;
  canReview: boolean;
  createdAt: string;
};

export const secretApprovalCeKeys = {
  policies: (projectId: string, kind: TSecretApprovalCeKind) =>
    ["secret-approval-ce", projectId, kind, "policies"] as const,
  requests: (projectId: string, kind: TSecretApprovalCeKind) =>
    ["secret-approval-ce", projectId, kind, "requests"] as const
};

export const useSecretApprovalCePolicies = (projectId: string, kind: TSecretApprovalCeKind) =>
  useQuery({
    queryKey: secretApprovalCeKeys.policies(projectId, kind),
    enabled: Boolean(projectId),
    queryFn: async () => {
      const { data } = await apiRequest.get<{ policies: TSecretApprovalCePolicy[] }>(
        `/api/v1/ce/${KIND_PATH[kind]}/projects/${projectId}/policies`
      );
      return data.policies;
    }
  });

export type TCreateSecretApprovalCePolicy = {
  name: string;
  environments: string[];
  secretPath: string;
  approverUserIds: string[];
  requiredApprovals: number;
  allowedSelfApprovals: boolean;
  enforcementLevel: "hard" | "soft";
};

export const useCreateSecretApprovalCePolicy = (projectId: string, kind: TSecretApprovalCeKind) => {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: async (dto: TCreateSecretApprovalCePolicy) => {
      const constraints =
        kind === "secret-access"
          ? {
              allowedSelfApprovals: dto.allowedSelfApprovals,
              requestExpirationTime: null,
              maxTimePeriod: null,
              requireJustification: false
            }
          : { allowedSelfApprovals: dto.allowedSelfApprovals, enforceOnSecretImports: false };
      const { data } = await apiRequest.post(
        `/api/v1/ce/${KIND_PATH[kind]}/projects/${projectId}/policies`,
        {
          name: dto.name,
          environments: dto.environments,
          secretPath: dto.secretPath,
          enforcementLevel: dto.enforcementLevel,
          steps: [
            {
              requiredApprovals: dto.requiredApprovals,
              approvers: dto.approverUserIds.map((id) => ({ type: "user", id }))
            }
          ],
          constraints
        }
      );
      return data;
    },
    onSuccess: () =>
      queryClient.invalidateQueries({ queryKey: secretApprovalCeKeys.policies(projectId, kind) })
  });
};

export const useDeleteSecretApprovalCePolicy = (projectId: string, kind: TSecretApprovalCeKind) => {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: async (policyId: string) => {
      await apiRequest.delete(`/api/v1/ce/${KIND_PATH[kind]}/policies/${policyId}`);
    },
    onSuccess: () =>
      queryClient.invalidateQueries({ queryKey: secretApprovalCeKeys.policies(projectId, kind) })
  });
};

export const useSecretApprovalCeRequests = (projectId: string, kind: TSecretApprovalCeKind) =>
  useQuery({
    queryKey: secretApprovalCeKeys.requests(projectId, kind),
    enabled: Boolean(projectId),
    queryFn: async () => {
      const { data } = await apiRequest.get<{ requests: TSecretApprovalCeRequest[] }>(
        `/api/v1/approval-policies/${kind}/requests`,
        { params: { scope: "project", id: projectId } }
      );
      return data.requests;
    }
  });

export const useCreateSecretAccessCeRequest = (projectId: string) => {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: async (dto: {
      environment: string;
      secretPath: string;
      justification?: string;
      temporaryRange: string;
    }) => {
      const { data } = await apiRequest.post(
        `/api/v1/ce/secret-access/projects/${projectId}/requests`,
        {
          environment: dto.environment,
          secretPath: dto.secretPath,
          permissions: [
            {
              subject: "secrets",
              action: ["describeSecret", "readValue"],
              conditions: { environment: dto.environment, secretPath: dto.secretPath }
            }
          ],
          isTemporary: true,
          temporaryRange: dto.temporaryRange,
          justification: dto.justification
        }
      );
      return data;
    },
    onSuccess: () =>
      queryClient.invalidateQueries({
        queryKey: secretApprovalCeKeys.requests(projectId, "secret-access")
      })
  });
};

export const useReviewSecretApprovalCeRequest = (
  projectId: string,
  kind: TSecretApprovalCeKind
) => {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: async (dto: {
      requestId: string;
      decision: "approve" | "reject";
      comment?: string;
    }) => {
      const { data } = await apiRequest.post(
        `/api/v1/approval-policies/${kind}/requests/${dto.requestId}/${dto.decision}`,
        { comment: dto.comment }
      );
      return data;
    },
    onSuccess: () =>
      queryClient.invalidateQueries({ queryKey: secretApprovalCeKeys.requests(projectId, kind) })
  });
};

export const useMergeSecretChangeCeRequest = (projectId: string) => {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: async (requestId: string) => {
      const { data } = await apiRequest.post(
        `/api/v1/ce/secret-change/requests/${requestId}/merge`
      );
      return data;
    },
    onSuccess: () =>
      queryClient.invalidateQueries({
        queryKey: secretApprovalCeKeys.requests(projectId, "ce-secret-change")
      })
  });
};

export type TSecretChangeCeDetail = {
  slug: string;
  hasMerged: boolean;
  commitMessage?: string | null;
  commits: {
    id: string;
    op: "create" | "update" | "delete";
    key: string;
    tagIds: string[];
    hasValue: boolean;
    hasComment: boolean;
  }[];
};

export const useSecretChangeCeDetail = (requestId: string, enabled: boolean) =>
  useQuery({
    queryKey: ["secret-approval-ce", "change-detail", requestId] as const,
    enabled,
    queryFn: async () => {
      const { data } = await apiRequest.get<TSecretChangeCeDetail>(
        `/api/v1/ce/secret-change/requests/${requestId}`
      );
      return data;
    }
  });
