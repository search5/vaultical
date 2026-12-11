import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";

import { apiRequest } from "@app/config/request";

export type TCeScimToken = {
  id: string;
  orgId: string;
  description: string;
  tokenPrefix: string;
  ttlDays: number | null;
  expiresAt: string | null;
  lastUsedAt: string | null;
  createdByUserId: string | null;
  createdAt: string;
  updatedAt: string;
};

export type TCeScimCreateTokenInput = {
  description: string;
  ttlDays?: number | null;
};

export type TCeScimCreateTokenResult = {
  token: TCeScimToken;
  scimToken: string;
};

export type TCeScimEvent = {
  id: string;
  orgId: string;
  tokenId: string | null;
  method: string;
  path: string;
  resourceType: "User" | "Group";
  resourceId: string | null;
  statusCode: number;
  summary: string;
  createdAt: string;
};

export type TCeScimPrerequisites = {
  ready: boolean;
  hasVerifiedEmailDomain: boolean;
  hasActiveSamlOrOidc: boolean;
  missing: string[];
};

export const ceScimKeys = {
  prerequisites: () => ["ce-scim-prerequisites"] as const,
  tokens: () => ["ce-scim-tokens"] as const,
  events: (limit: number) => ["ce-scim-events", limit] as const
};

export const useListCeScimTokens = () =>
  useQuery({
    queryKey: ceScimKeys.tokens(),
    queryFn: async () => {
      const { data } = await apiRequest.get<{ tokens: TCeScimToken[] }>("/api/v1/ce/scim/tokens");
      return data.tokens;
    }
  });

export const useCreateCeScimToken = () => {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: async (payload: TCeScimCreateTokenInput) => {
      const { data } = await apiRequest.post<TCeScimCreateTokenResult>(
        "/api/v1/ce/scim/tokens",
        payload
      );
      return data;
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ceScimKeys.tokens() });
    }
  });
};

export const useDeleteCeScimToken = () => {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: async (tokenId: string) => {
      const { data } = await apiRequest.delete<{ deleted: boolean }>(
        `/api/v1/ce/scim/tokens/${encodeURIComponent(tokenId)}`
      );
      return data;
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ceScimKeys.tokens() });
    }
  });
};

export const useListCeScimEvents = (limit = 50) =>
  useQuery({
    queryKey: ceScimKeys.events(limit),
    queryFn: async () => {
      const { data } = await apiRequest.get<{ events: TCeScimEvent[] }>("/api/v1/ce/scim/events", {
        params: { limit }
      });
      return data.events;
    }
  });

export const useGetCeScimPrerequisites = () =>
  useQuery({
    queryKey: ceScimKeys.prerequisites(),
    queryFn: async () => {
      const { data } = await apiRequest.get<TCeScimPrerequisites>("/api/v1/ce/scim/prerequisites");
      return data;
    }
  });
