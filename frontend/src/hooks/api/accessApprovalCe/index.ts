import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";

import { apiRequest } from "@app/config/request";

export type TCeApprovalPolicy = {
  id: string;
  projectId: string;
  name: string;
  policyType: "secret_access" | "secret_change";
  envSlug: string;
  secretPath: string;
  approverUserIds: string[];
  approverGroupIds: string[];
  approvalsRequired: number;
  allowSelfApproval: boolean;
  enforcementLevel: "hard" | "soft";
  bypassForMachineIdentities: boolean;
  isActive: boolean;
};

export type TCeApprovalRequest = {
  id: string;
  projectId: string;
  policyId: string;
  requestType: "secret_access" | "secret_change";
  requesterType: "user" | "identity";
  requesterId: string;
  status: "open" | "approved" | "rejected" | "merged" | "expired";
  justification: string;
  isTemporary: boolean;
  ttlMinutes: number | null;
  expiresAt: string | null;
  createdAt: string;
};

export type TCeAccessGrant = {
  id: string;
  projectId: string;
  requestId: string;
  granteeType: "user" | "identity";
  granteeId: string;
  envSlug: string;
  secretPath: string;
  actions: string[];
  expiresAt: string;
  revokedAt: string | null;
};

export type TCeOrgAdditionalPrivilege = {
  id: string;
  orgId: string;
  actorType: "user" | "identity";
  actorId: string;
  slug: string;
  permissions: unknown[];
  isTemporary: boolean;
  temporaryRange: string | null;
  temporaryAccessEndTime: string | null;
};

export const ceApprovalKeys = {
  policies: (projectId: string) => ["ce-approval", projectId, "policies"] as const,
  requests: (projectId: string) => ["ce-approval", projectId, "requests"] as const,
  grants: (projectId: string) => ["ce-approval", projectId, "grants"] as const,
  orgPrivs: () => ["ce-org-additional-privileges"] as const
};

export const useCeApprovalPolicies = (projectId: string) =>
  useQuery({
    queryKey: ceApprovalKeys.policies(projectId),
    enabled: Boolean(projectId),
    queryFn: async () => {
      const { data } = await apiRequest.get<{ policies: TCeApprovalPolicy[] }>(
        `/api/v1/ce/access-control/projects/${projectId}/approval-policies`
      );
      return data.policies;
    }
  });

export const useCreateCeApprovalPolicy = (projectId: string) => {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (payload: {
      name: string;
      policyType: "secret_access" | "secret_change";
      envSlug: string;
      secretPath?: string;
      approverUserIds: string[];
      approvalsRequired?: number;
      allowSelfApproval?: boolean;
      enforcementLevel?: "hard" | "soft";
      bypassForMachineIdentities?: boolean;
    }) => {
      const { data } = await apiRequest.post<{ policy: TCeApprovalPolicy }>(
        `/api/v1/ce/access-control/projects/${projectId}/approval-policies`,
        payload
      );
      return data.policy;
    },
    onSuccess: () => qc.invalidateQueries({ queryKey: ceApprovalKeys.policies(projectId) })
  });
};

export const useDeleteCeApprovalPolicy = (projectId: string) => {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (policyId: string) => {
      await apiRequest.delete(
        `/api/v1/ce/access-control/projects/${projectId}/approval-policies/${policyId}`
      );
    },
    onSuccess: () => qc.invalidateQueries({ queryKey: ceApprovalKeys.policies(projectId) })
  });
};

export const useCeApprovalRequests = (projectId: string) =>
  useQuery({
    queryKey: ceApprovalKeys.requests(projectId),
    enabled: Boolean(projectId),
    queryFn: async () => {
      const { data } = await apiRequest.get<{ requests: TCeApprovalRequest[] }>(
        `/api/v1/ce/access-control/projects/${projectId}/approval-requests`
      );
      return data.requests;
    }
  });

export const useCreateCeApprovalRequest = (projectId: string) => {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (payload: {
      policyId: string;
      justification?: string;
      isTemporary?: boolean;
      ttlMinutes?: number;
      commits?: Array<Record<string, unknown>>;
    }) => {
      const { data } = await apiRequest.post<{ request: TCeApprovalRequest }>(
        `/api/v1/ce/access-control/projects/${projectId}/approval-requests`,
        payload
      );
      return data.request;
    },
    onSuccess: () => qc.invalidateQueries({ queryKey: ceApprovalKeys.requests(projectId) })
  });
};

export const useReviewCeApprovalRequest = (projectId: string) => {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (payload: {
      requestId: string;
      decision: "approved" | "rejected";
      comment?: string;
    }) => {
      const { data } = await apiRequest.post<{ status: string }>(
        `/api/v1/ce/access-control/projects/${projectId}/approval-requests/${payload.requestId}/review`,
        { decision: payload.decision, comment: payload.comment }
      );
      return data;
    },
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ceApprovalKeys.requests(projectId) });
      qc.invalidateQueries({ queryKey: ceApprovalKeys.grants(projectId) });
    }
  });
};

export const useMergeCeApprovalRequest = (projectId: string) => {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (requestId: string) => {
      const { data } = await apiRequest.post<{ status: string }>(
        `/api/v1/ce/access-control/projects/${projectId}/approval-requests/${requestId}/merge`
      );
      return data;
    },
    onSuccess: () => qc.invalidateQueries({ queryKey: ceApprovalKeys.requests(projectId) })
  });
};

export const useCeAccessGrants = (projectId: string) =>
  useQuery({
    queryKey: ceApprovalKeys.grants(projectId),
    enabled: Boolean(projectId),
    queryFn: async () => {
      const { data } = await apiRequest.get<{ grants: TCeAccessGrant[] }>(
        `/api/v1/ce/access-control/projects/${projectId}/access-grants`
      );
      return data.grants;
    }
  });

export const useRevokeCeAccessGrant = (projectId: string) => {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (grantId: string) => {
      await apiRequest.delete(
        `/api/v1/ce/access-control/projects/${projectId}/access-grants/${grantId}`
      );
    },
    onSuccess: () => qc.invalidateQueries({ queryKey: ceApprovalKeys.grants(projectId) })
  });
};

export const useCeOrgAdditionalPrivileges = () =>
  useQuery({
    queryKey: ceApprovalKeys.orgPrivs(),
    queryFn: async () => {
      const { data } = await apiRequest.get<{ privileges: TCeOrgAdditionalPrivilege[] }>(
        "/api/v1/ce/access-control/org/additional-privileges"
      );
      return data.privileges;
    }
  });

export const useCreateCeOrgAdditionalPrivilege = () => {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (body: {
      actorType: "user" | "identity";
      actorId: string;
      slug: string;
      permissions: unknown[];
      isTemporary?: boolean;
      temporaryRange?: string | null;
    }) => {
      const { data } = await apiRequest.post<{ privilege: TCeOrgAdditionalPrivilege }>(
        "/api/v1/ce/access-control/org/additional-privileges",
        body
      );
      return data.privilege;
    },
    onSuccess: () => qc.invalidateQueries({ queryKey: ceApprovalKeys.orgPrivs() })
  });
};

export const useDeleteCeOrgAdditionalPrivilege = () => {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (privilegeId: string) => {
      await apiRequest.delete(
        `/api/v1/ce/access-control/org/additional-privileges/${privilegeId}`
      );
    },
    onSuccess: () => qc.invalidateQueries({ queryKey: ceApprovalKeys.orgPrivs() })
  });
};
