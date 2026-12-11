import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";

import { apiRequest } from "@app/config/request";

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
  orgPrivs: () => ["ce-org-additional-privileges"] as const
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
